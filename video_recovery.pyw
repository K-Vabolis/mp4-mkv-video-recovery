"""Video Recovery: finds deleted MP4, MKV (also MOV, M4V, WebM) videos on NTFS drives.

Three searches, all read-only on the scanned drive, standard Python library only:
  1. Deleted-file records (the $MFT): finds videos with their original names, even when the
     file was split into pieces (fragmented), and tells you how much of it was overwritten.
  2. Signature search of all free space, sector by sector: finds videos whose record is gone.
  3. Partly damaged videos (cut off at the end) are listed too, if the start/index survived.
"""
import bisect, ctypes, os, queue, re, shutil, string, struct, sys, threading, time

CHUNK = 16 * 1024 * 1024
RECORD_CHUNK = 4 * 1024 * 1024
EBML = b"\x1a\x45\xdf\xa3"
MP4_BRANDS = {b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"avc1",
              b"M4V ", b"M4VH", b"M4VP", b"dash", b"mmp4", b"MSNV", b"XAVC", b"qt  ", b"3gp4",
              b"3gp5", b"3gp6", b"3g2a", b"f4v ", b"mp71", b"hvc1", b"hev1", b"av01"}
MP4_BOXES = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"meta", b"moof",
             b"mfra", b"sidx", b"styp", b"pdin", b"udta", b"emsg", b"prft"}
MKV_PARTS = {0x114D9B74, 0x1549A966, 0x1654AE6B, 0x1F43B675, 0x1C53BB6B,
             0x1254C367, 0x1043A770, 0x1941A469, 0xEC, 0xBF}
EXTENSIONS = {".mp4": "mp4", ".m4v": "mp4", ".mov": "mp4", ".mkv": "mkv", ".webm": "mkv"}
SIGNATURES = (("mp4", 4, b"f", b"ftyp"), ("mkv", 0, b"\x1a", EBML))
POP = bytes(bin(i).count("1") for i in range(256))


class Volume:
    """Raw reader. Windows only allows sector-aligned reads on a drive. Unreadable (bad)
    areas come back as zeros instead of stopping the scan."""
    def __init__(self, path, size):
        self.fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        self.size = size
        self.lock = threading.Lock()
        self.bad = 0

    def _raw(self, start, length):
        out = bytearray()
        os.lseek(self.fd, start, os.SEEK_SET)
        while len(out) < length:
            piece = os.read(self.fd, length - len(out))
            if not piece:
                break
            out += piece
        return bytes(out)

    def _patched(self, start, length):
        parts = []
        for p in range(start, start + length, 65536):
            n = min(65536, start + length - p)
            try:
                parts.append(self._raw(p, n))
            except OSError:
                self.bad += 1
                parts.append(bytes(n))
        return b"".join(parts)

    def read_strict(self, pos, length):
        """Like read, but lets a real read error through instead of returning zeros."""
        with self.lock:
            return self._raw(pos, length)

    def read(self, pos, length):
        if pos < 0 or pos >= self.size or length <= 0:
            return b""
        start = pos - pos % 4096
        end = min(self.size, (pos + length + 4095) // 4096 * 4096)
        with self.lock:
            try:
                data = self._raw(start, end - start)
            except OSError:
                data = self._patched(start, end - start)
        return data[pos - start:pos - start + length]

    def close(self):
        os.close(self.fd)


class Extents:
    """A file stored in several pieces, read as if it were one. runs: [(disk byte, length)],
    disk byte None means an empty (sparse) piece."""
    def __init__(self, vol, runs, size):
        self.vol, self.runs, self.size, self.starts = vol, runs, size, []
        total = 0
        for _, n in runs:
            self.starts.append(total)
            total += n
        self.size = min(size, total)

    def read(self, pos, length):
        if pos < 0 or pos >= self.size:
            return b""
        length = min(length, self.size - pos)
        out, i = [], bisect.bisect_right(self.starts, pos) - 1
        while length > 0 and i < len(self.runs):
            disk, n = self.runs[i]
            offset = pos - self.starts[i]
            take = min(n - offset, length)
            data = bytes(take) if disk is None else self.vol.read(disk + offset, take)
            out.append(data)
            if len(data) < take:
                break
            pos, length, i = pos + take, length - take, i + 1
        return b"".join(out)


def boxes(data):
    """Child boxes of an MP4 box body."""
    i = 0
    while i + 8 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, i)
        head = 8
        if size == 1 and i + 16 <= len(data):
            size, head = struct.unpack_from(">Q", data, i + 8)[0], 16
        if size < head or i + size > len(data):
            return
        yield kind, data[i + head:i + size]
        i += size


def check_mp4(vol, pos, limit):
    """Return (size, seconds, complete) for an MP4 video starting at pos, else None.
    complete is False when the end is cut off but the index (moov) survived, so the
    first part of the video can still play."""
    head = vol.read(pos, 16)
    if head[4:8] != b"ftyp" or head[8:12] not in MP4_BRANDS:
        return None
    at, moov, has_data, cut = pos, None, False, False
    while at + 8 <= limit:
        h = vol.read(at, 16)
        if len(h) < 8:
            break
        size, kind = struct.unpack_from(">I4s", h)
        min_size = 8
        if size == 1 and len(h) == 16:
            size, min_size = struct.unpack_from(">Q", h, 8)[0], 16
        if kind not in MP4_BOXES or size < min_size or (kind == b"ftyp" and at != pos):
            break
        if at + size > limit:
            cut = kind in (b"mdat", b"moof")
            has_data = has_data or cut
            break
        if kind == b"moov" and size <= 128 * 1024 * 1024:
            moov = vol.read(at + min_size, size - min_size)
        has_data = has_data or kind in (b"mdat", b"moof")
        at += size
    if not moov or not has_data or b"vide" not in moov:
        return None
    seconds = None
    for kind, body in boxes(moov):
        if kind == b"mvhd" and len(body) >= 32:
            fmt, offset = (">IQ", 20) if body[0] == 1 else (">II", 12)
            scale, length = struct.unpack_from(fmt, body, offset)
            seconds = length / scale if scale and length else None
    return (limit - pos, seconds, False) if cut else (at - pos, seconds, True)


def vint(data, i, keep_marker=False):
    """EBML variable-length number: (value, width). Value None means unknown size."""
    if i >= len(data) or not data[i]:
        raise ValueError("bad number")
    width = 9 - data[i].bit_length()
    if i + width > len(data):
        raise ValueError("short number")
    raw = int.from_bytes(data[i:i + width], "big")
    if keep_marker:
        return raw, width
    value = raw & ((1 << (7 * width)) - 1)
    return (None if value == (1 << (7 * width)) - 1 else value), width


def element(data, i):
    ident, a = vint(data, i, True)
    size, b = vint(data, i + a)
    return ident, size, a + b


def mkv_info(info):
    """(seconds or None, timecode scale in ns) from an MKV Info element."""
    scale, duration, i = 1_000_000, None, 0
    while i < len(info):
        ident, size, head = element(info, i)
        if size is None:
            break
        body = info[i + head:i + head + size]
        if ident == 0x2AD7B1:
            scale = int.from_bytes(body, "big")
        elif ident == 0x4489 and size in (4, 8):
            duration = struct.unpack(">f" if size == 4 else ">d", body)[0]
        i += head + size
    return (None if duration is None else duration * scale / 1e9), scale


def check_mkv(vol, pos, limit):
    """Return (size, seconds, complete) for an MKV/WebM video starting at pos, else None.
    Walks every top-level part. If it breaks off after at least one picture cluster, the
    good part is reported as incomplete (it still plays up to there)."""
    try:
        start = vol.read(pos, 4096)
        ident, size, head = element(start, 0)
        if ident != 0x1A45DFA3 or not size or size > 4000:
            return None
        header = start[:head + size]
        if b"\x42\x82\x88matroska" not in header and b"\x42\x82\x84webm" not in header:
            return None
        at = pos + head + size
        ident, size, head = element(vol.read(at, 12), 0)
        if ident != 0x18538067:
            return None
        at += head
        declared = None if size is None else at + size
        complete = declared is not None and declared <= limit
        end = limit if declared is None or declared > limit else declared
        seconds, scale, clusters, tracks, last, good = None, 1_000_000, 0, False, None, at
        while at < end:
            try:
                ident, size, head = element(vol.read(at, 12), 0)
            except ValueError:
                complete = False
                break
            if ident not in MKV_PARTS or size is None or at + head + size > end:
                complete = False
                break
            if ident == 0x1F43B675:
                clusters += 1
                body = vol.read(at + head, 12)
                try:
                    sub, length, sub_head = element(body, 0)
                    if sub == 0xE7 and length and length <= 8:
                        last = int.from_bytes(body[sub_head:sub_head + length], "big")
                except ValueError:
                    pass
            elif ident == 0x1654AE6B:
                tracks = True
            elif ident == 0x1549A966 and size < 65536:
                seconds, scale = mkv_info(vol.read(at + head, size))
            at += head + size
            good = at
        if not clusters or not tracks:
            return None
        if seconds is None and last is not None:
            seconds = last * scale / 1e9
        if complete and good < end:
            complete = False
        return good - pos, seconds, complete
    except (ValueError, struct.error):
        return None


# ---------------------------------------------------------------- NTFS records
def ntfs_layout(vol):
    """(cluster size, cluster count, MFT byte position, record size) from the boot sector."""
    boot = vol.read_strict(0, 4096)[:512]
    if boot[3:11] != b"NTFS    ":
        raise OSError("This drive is not a readable NTFS volume. Its first bytes are "
                      f"{boot[:16].hex(' ')} (an NTFS drive starts with 'NTFS' at byte 3). "
                      "It may be encrypted (BitLocker, VeraCrypt) or a virtual or cloud drive.")
    sector = struct.unpack_from("<H", boot, 0x0B)[0]
    per = boot[0x0D]
    cluster = sector * (per if per <= 128 else 1 << (256 - per))
    count = struct.unpack_from("<Q", boot, 0x28)[0] * sector // cluster
    mft = struct.unpack_from("<Q", boot, 0x30)[0] * cluster
    code = struct.unpack_from("<b", boot, 0x40)[0]
    return cluster, count, mft, (code * cluster if code > 0 else 1 << -code)


def fix_record(raw):
    """Undo NTFS's check-value swap in a file record. None if it is not a sound record."""
    if len(raw) < 48 or raw[:4] != b"FILE":
        return None
    rec = bytearray(raw)
    usa, parts = struct.unpack_from("<HH", rec, 4)
    if parts < 2 or usa + 2 * parts > len(rec) or (parts - 1) * 512 > len(rec):
        return None
    check = rec[usa:usa + 2]
    for i in range(1, parts):
        end = i * 512
        if rec[end - 2:end] != check:
            return None
        rec[end - 2:end] = rec[usa + 2 * i:usa + 2 * i + 2]
    return rec


def attributes(rec):
    """(type, offset, length) of each attribute in a file record."""
    at = struct.unpack_from("<H", rec, 0x14)[0]
    while at + 16 <= len(rec):
        kind, length = struct.unpack_from("<II", rec, at)
        if kind == 0xFFFFFFFF or length < 16 or at + length > len(rec):
            break
        yield kind, at, length
        at += length


def parse_runs(rec, i, end):
    """Decode an NTFS run list into [(first cluster or None for empty, cluster count)]."""
    out, lcn = [], 0
    while i < end and rec[i]:
        n, m = rec[i] & 15, rec[i] >> 4
        i += 1
        if n == 0 or i + n + m > end:
            break
        length = int.from_bytes(rec[i:i + n], "little")
        i += n
        if m == 0:
            out.append((None, length))
        else:
            lcn += int.from_bytes(rec[i:i + m], "little", signed=True)
            out.append((lcn, length))
        i += m
    return out


def file_data(rec):
    """(size, run list) of a record's main data stream, or None if small/absent."""
    for kind, at, length in attributes(rec):
        if kind == 0x80 and rec[at + 9] == 0 and rec[at + 8]:
            if struct.unpack_from("<Q", rec, at + 0x10)[0] != 0:
                return None
            size = struct.unpack_from("<Q", rec, at + 0x30)[0]
            run = at + struct.unpack_from("<H", rec, at + 0x20)[0]
            return size, parse_runs(rec, run, at + length)
    return None


def file_name(rec):
    """Original file name (long name preferred)."""
    best = ""
    for kind, at, length in attributes(rec):
        if kind == 0x30 and not rec[at + 8]:
            body = at + struct.unpack_from("<H", rec, at + 0x14)[0]
            if body + 0x42 > len(rec):
                continue
            n, space = rec[body + 0x40], rec[body + 0x41]
            name = rec[body + 0x42:body + 0x42 + 2 * n].decode("utf-16le", "replace")
            if name and (not best or space != 2):
                best = name
    return best


def byte_runs(runs, cluster, size):
    """Run list in clusters -> [(disk byte or None, length)] trimmed to the file size."""
    out, left = [], size
    for lcn, n in runs:
        take = min(n * cluster, left)
        if take <= 0:
            break
        out.append((None if lcn is None else lcn * cluster, take))
        left -= take
    return out


def ntfs_bitmap(vol):
    """Read the free-space map straight off an NTFS volume (the $Bitmap file, MFT record 6).
    Used when Windows refuses to hand it over. Return (bitmap, cluster size, cluster count)."""
    cluster, count, mft, size = ntfs_layout(vol)
    record = fix_record(vol.read(mft + 6 * size, size))
    if record is None:
        raise OSError("Could not find the drive's free-space map.")
    for kind, at, length in attributes(record):
        if kind == 0x80 and record[at + 8] and not record[at + 9]:
            wanted = struct.unpack_from("<Q", record, at + 0x30)[0]
            runs = parse_runs(record, at + struct.unpack_from("<H", record, at + 0x20)[0], at + length)
            bitmap = bytearray()
            for lcn, n in runs:
                if lcn is None:
                    bitmap += bytes(n * cluster)
                    continue
                for done in range(0, n * cluster, CHUNK):
                    bitmap += vol.read(lcn * cluster + done, min(CHUNK, n * cluster - done))
            if len(bitmap) < wanted or wanted * 8 < count:
                break
            return bitmap[:wanted], cluster, count
    raise OSError("Could not read the drive's free-space map.")


def used_bits(bitmap, a, b):
    """How many clusters in [a, b) are in use. Clusters past the end of the map count as used."""
    n = len(bitmap) * 8
    extra, b = max(0, b - max(a, n)), min(b, n)
    if a >= b:
        return extra
    lo, hi = (a + 7) // 8, b // 8
    if lo >= hi:
        return extra + sum(bitmap[i >> 3] >> (i & 7) & 1 for i in range(a, b))
    edge = list(range(a, lo * 8)) + list(range(hi * 8, b))
    return (extra + sum(bitmap[i >> 3] >> (i & 7) & 1 for i in edge)
            + sum(bitmap[lo:hi].translate(POP)))


def free_runs(bitmap, clusters):
    """(first, end) cluster ranges whose bitmap bits are 0."""
    start = None
    for index, byte in enumerate(bitmap):
        base = index * 8
        if byte == 0xFF and start is None or byte == 0 and start is not None:
            continue
        for bit in range(8):
            used = byte >> bit & 1
            if not used and start is None:
                start = base + bit
            elif used and start is not None:
                yield start, min(base + bit, clusters)
                start = None
    if start is not None and start < clusters:
        yield start, clusters


def blank_share(src, size, samples=32):
    """Share of evenly spread 512-byte samples that are all zeros (erased or never written)."""
    if size < 8192:
        return 0.0
    blank = sum(not any(src.read((size - 4096) * i // (samples - 1) // 512 * 512, 512))
                for i in range(samples))
    return blank / samples


def describe(res, size, intact, erased, blank=0.0):
    """(usable, status text) for a candidate video."""
    if res is None:
        return False, "Erased (TRIM / zeroed)" if erased else "Overwritten"
    notes = []
    if not (res[2] and res[0] >= size - 4096):
        notes.append("Cut off, partly playable")
    if intact < 0.9999:
        notes.append(f"{intact * 100:.0f}% of data not reused")
    if blank:
        notes.append(f"~{blank * 100:.0f}% of it is blank")
    return True, ", ".join(notes) or "Intact"


def scan_records(vol, layout, bitmap, kinds, found, progress, stop):
    """Search the deleted-file records of the NTFS master file table for video files."""
    cluster, count, mft, rsize = layout
    base = fix_record(vol.read(mft, rsize))
    data = file_data(base) if base else None
    if not data:
        return set()
    size, runs = data
    total, index, starts = max(size // rsize, 1), 0, set()
    for disk, n in byte_runs(runs, cluster, size):
        if disk is None:
            index += n // rsize
            continue
        for offset in range(0, n, RECORD_CHUNK):
            if stop.is_set():
                return starts
            blob = vol.read(disk + offset, min(RECORD_CHUNK, n - offset))
            for k in range(0, len(blob) - rsize + 1, rsize):
                index += 1
                raw = blob[k:k + rsize]
                if raw[:4] != b"FILE" or struct.unpack_from("<H", raw, 0x16)[0] & 3:
                    continue  # still in use, or a folder
                if struct.unpack_from("<Q", raw, 0x20)[0] & 0xFFFFFFFFFFFF:
                    continue  # extension record of another file
                rec = fix_record(raw)
                name = file_name(rec) if rec else ""
                kind = EXTENSIONS.get(os.path.splitext(name)[1].lower())
                info = file_data(rec) if kind in kinds else None
                if not info or info[0] < 65536:
                    continue
                length, pieces = info
                disks = byte_runs(pieces, cluster, length)
                length = sum(n for _, n in disks)
                if not disks or disks[0][0] is None or length < 65536:
                    continue
                clusters = sum(n for lcn, n in pieces if lcn is not None)
                used = sum(used_bits(bitmap, lcn, lcn + n) for lcn, n in pieces if lcn is not None)
                ext = Extents(vol, disks, length)
                try:
                    res = (check_mp4 if kind == "mp4" else check_mkv)(ext, 0, length)
                except OSError:
                    res = None
                erased = not any(ext.read(0, 4096))
                usable, status = describe(res, length, 1 - used / max(clusters, 1), erased,
                                          blank_share(ext, length) if res else 0.0)
                starts.add(disks[0][0])
                found({"source": "Record", "name": name, "kind": kind, "size": length,
                       "seconds": res[1] if res else None, "runs": disks,
                       "status": status, "ok": usable})
            progress(index, total)
    return starts


def scan(vol, runs, cluster, kinds, deep, progress, found, stop, known=()):
    """Signature search of free space. runs are free byte ranges [(start, end)], sorted.
    deep checks every 512-byte sector instead of only cluster starts."""
    step = 512 if deep else cluster
    total, done, skip_until = sum(e - s for s, e in runs) or 1, 0, 0
    starts = [s for s, _ in runs]
    piece = CHUNK - CHUNK % cluster
    q = queue.Queue(maxsize=4)

    def reader():  # reads ahead while the previous block is being searched
        try:
            for start, end in runs:
                pos = start
                while pos < end:
                    if stop.is_set():
                        return
                    n = min(piece, end - pos)
                    q.put((pos, n, vol.read(pos, n)))
                    pos += n
        except Exception:
            pass
        finally:
            q.put(None)

    threading.Thread(target=reader, daemon=True).start()
    while True:
        item = q.get()
        if item is None or stop.is_set():
            return
        pos, length, data = item
        run_end = runs[bisect.bisect_right(starts, pos) - 1][1]
        hits = []
        for kind, offset, first, magic in SIGNATURES:
            if kind not in kinds:
                continue
            column = data[offset::step]  # one byte per sector or cluster: very fast to search
            i = column.find(first)
            while i >= 0:
                at = i * step + offset
                if data[at:at + 4] == magic:
                    hits.append((pos + i * step, kind))
                i = column.find(first, i + 1)
        for at, kind in sorted(hits):
            if at < skip_until or at in known:
                continue
            try:
                res = (check_mp4 if kind == "mp4" else check_mkv)(vol, at, run_end)
            except OSError:
                res = None
            if res:
                usable, status = describe(res, res[0], 1.0, False,
                                          blank_share(Extents(vol, [(at, res[0])], res[0]), res[0]))
                found({"source": "Carved", "name": "", "kind": kind, "size": res[0],
                       "seconds": res[1], "runs": [(at, res[0])], "status": status, "ok": True})
                skip_until = at + res[0]
        done += length
        progress(done, total)


# ---------------------------------------------------------------- Windows parts
def kernel():
    from ctypes import wintypes as w
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = w.HANDLE
    k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    k.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, w.LPVOID, w.DWORD, w.LPVOID, w.DWORD,
                                  ctypes.POINTER(w.DWORD), w.LPVOID]
    k.CloseHandle.argtypes = [w.HANDLE]
    return k


def filesystem(letter):
    name = ctypes.create_unicode_buffer(32)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(letter + "\\", None, 0, None, None, None, name, 32)
    return name.value if ok else ""


def read_bitmap(k, handle):
    """Which clusters are in use. Read 1 MB at a time, as big drives can refuse one huge request."""
    bitmap, lcn = bytearray(), 0
    out = ctypes.create_string_buffer(16 + 1024 * 1024)
    returned = ctypes.c_ulong()
    while True:
        first = ctypes.c_longlong(lcn)
        ok = k.DeviceIoControl(handle, 0x9006F, ctypes.byref(first), 8, out, len(out),
                               ctypes.byref(returned), None)
        error = 0 if ok else ctypes.get_last_error()
        if error not in (0, 234):  # 234 means there is more to read
            raise OSError(f"Windows would not list this drive's free space (error {error}).")
        piece = out.raw[16:returned.value]
        bitmap += piece
        if ok:
            return bitmap
        if not piece:
            raise OSError("Windows returned an empty free-space list.")
        lcn += len(piece) * 8


def open_drive(letter):
    """Return (Volume, free byte ranges, cluster size, bitmap, cluster count) for e.g. 'C:'."""
    sectors, bytes_per, free, clusters = (ctypes.c_ulong() for _ in range(4))
    if not ctypes.windll.kernel32.GetDiskFreeSpaceW(letter + "\\", ctypes.byref(sectors),
            ctypes.byref(bytes_per), ctypes.byref(free), ctypes.byref(clusters)):
        raise ctypes.WinError()
    cluster, count = sectors.value * bytes_per.value, clusters.value
    path = "\\\\.\\" + letter
    try:
        k = kernel()
        handle = k.CreateFileW(path, 0x80000000, 3, None, 3, 0, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            bitmap = read_bitmap(k, handle)
        finally:
            k.CloseHandle(handle)
    except OSError as refused:
        vol = Volume(path, sys.maxsize)
        try:
            bitmap, cluster, count = ntfs_bitmap(vol)
        except OSError as error:
            raise OSError(f"{refused}\nReading it directly also failed: {error}")
        finally:
            vol.close()
    runs = [(a * cluster, b * cluster) for a, b in free_runs(bitmap, count)]
    return Volume(path, count * cluster), runs, cluster, bitmap, count


def clean_name(name):
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .") or "video"


def unique(folder, name):
    stem, ext = os.path.splitext(name)
    path, n = os.path.join(folder, name), 1
    while os.path.exists(path):
        path = os.path.join(folder, f"{stem} ({n}){ext}")
        n += 1
    return path


# ---------------------------------------------------------------- Window
def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox

    root = tk.Tk()
    root.title("Video Recovery (MP4 and MKV)")
    root.geometry("980x620")
    events, stop, found_list = queue.Queue(), threading.Event(), []
    busy = {"on": False}
    latest = {}  # drive: (percent, seconds left)

    top = ttk.Frame(root, padding=10)
    top.pack(fill="x")
    ttk.Label(top, text="Drives to scan (NTFS only):").grid(row=0, column=0, sticky="w")
    drive_box = ttk.Frame(top)
    drive_box.grid(row=0, column=1, sticky="w")
    drives = {}
    for letter in (c + ":" for c in string.ascii_uppercase):
        if os.path.exists(letter + "\\") and filesystem(letter) == "NTFS":
            drives[letter] = tk.BooleanVar()
            ttk.Checkbutton(drive_box, text=letter, variable=drives[letter]).pack(side="left", padx=4)
    ttk.Label(top, text="Formats:").grid(row=1, column=0, sticky="w")
    kind_box = ttk.Frame(top)
    kind_box.grid(row=1, column=1, sticky="w")
    kinds = {name: tk.BooleanVar(value=True) for name in ("mp4", "mkv")}
    for name, var in kinds.items():
        ttk.Checkbutton(kind_box, text=name.upper() + (" (+MOV, M4V)" if name == "mp4" else " (+WebM)"),
                        variable=var).pack(side="left", padx=4)
    ttk.Label(top, text="Options:").grid(row=2, column=0, sticky="w")
    opt_box = ttk.Frame(top)
    opt_box.grid(row=2, column=1, sticky="w")
    deep = tk.BooleanVar(value=True)
    show_gone = tk.BooleanVar(value=False)
    min_len = tk.StringVar(value="0")
    ttk.Checkbutton(opt_box, text="Deep search (every sector)", variable=deep).pack(side="left", padx=4)
    ttk.Checkbutton(opt_box, text="Show unrecoverable", variable=show_gone).pack(side="left", padx=4)
    ttk.Label(opt_box, text="Hide shorter than (s):").pack(side="left", padx=(12, 2))
    ttk.Spinbox(opt_box, from_=0, to=3600, width=5, textvariable=min_len).pack(side="left")

    buttons = ttk.Frame(root, padding=(10, 0))
    buttons.pack(fill="x")
    bar = ttk.Progressbar(root, maximum=100)
    status = tk.StringVar(value="Tick the drives, then press Scan. Check the Recycle Bin first: "
                                "files there are not deleted yet.")

    cols = ("drive", "source", "name", "type", "length", "size", "status")
    table = ttk.Treeview(root, columns=cols, show="headings", selectmode="extended")
    for column, title, width in zip(cols, ("Drive", "Found by", "Name", "Type", "Length",
                                           "Size (MB)", "Condition"), (50, 70, 230, 55, 80, 90, 260)):
        table.heading(column, text=title)
        table.column(column, width=width, anchor="w" if column in ("name", "status") else "center")

    def show(i):
        item = found_list[i]
        try:
            minimum = float(min_len.get())
        except ValueError:
            minimum = 0
        seconds = item["seconds"]
        if (not item["ok"] and not show_gone.get()) or (seconds is not None and seconds < minimum):
            return
        length = "unknown" if seconds is None or not 0 <= seconds < 10 ** 6 else time.strftime(
            "%H:%M:%S", time.gmtime(seconds))
        table.insert("", "end", iid=str(i), values=(
            item["drive"], item["source"], item["name"] or "(name lost)", item["kind"].upper(),
            length, f"{item['size'] / 1048576:,.1f}", item["status"]))

    def refresh(*_):
        table.delete(*table.get_children())
        for i in range(len(found_list)):
            show(i)

    show_gone.trace_add("write", refresh)
    min_len.trace_add("write", refresh)

    def scan_drive(letter, chosen, deep_on):
        vol = None
        try:
            vol, runs, cluster, bitmap, count = open_drive(letter)
            began = time.time()

            def report(percent):
                left = (100 - percent) * (time.time() - began) / percent if percent else 0
                events.put(("progress", letter, percent, left))

            def hit(item):
                item["drive"] = letter
                events.put(("found", item))

            known = set()
            try:  # search 1: deleted-file records
                events.put(("status", f"{letter} reading deleted-file records..."))
                known = scan_records(vol, ntfs_layout(vol) + (), bitmap, chosen, hit,
                                     lambda d, t: report(10 * d / t), stop)
            except OSError as error:
                events.put(("status", f"{letter} records skipped: {error}"))
            began = time.time()  # search 2: signatures in free space
            scan(vol, runs, cluster, chosen, deep_on,
                 lambda d, t: report(10 + 90 * d / t), hit, stop, known)
            if vol.bad:
                events.put(("status", f"{letter}: {vol.bad} unreadable areas were skipped."))
        except Exception as error:
            events.put(("error", letter, str(error)))
        finally:
            if vol:
                vol.close()

    def worker(picked, chosen, deep_on):
        # Drives are scanned at the same time, so the wait is only as long as the slowest one.
        threads = [threading.Thread(target=scan_drive, args=(d, chosen, deep_on), daemon=True)
                   for d in picked]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        events.put(("done",))

    def start():
        picked = [d for d, v in drives.items() if v.get()]
        chosen = {k for k, v in kinds.items() if v.get()}
        if busy["on"] or not picked or not chosen:
            status.set("Tick at least one drive and one format.")
            return
        found_list.clear()
        latest.clear()
        table.delete(*table.get_children())
        stop.clear()
        busy["on"] = True
        status.set("Reading the drive's free-space map...")
        threading.Thread(target=worker, args=(picked, chosen, deep.get()), daemon=True).start()

    def recover():
        rows = table.selection()
        if busy["on"] or not rows:
            status.set("Wait for the scan to finish (or press Stop), then select videos.")
            return
        folder = filedialog.askdirectory(title="Save to a drive you did NOT delete from")
        if not folder:
            return
        target = os.path.splitdrive(os.path.abspath(folder))[0].upper()
        picked = [found_list[int(r)] for r in rows]
        if target in {v["drive"] for v in picked}:
            messagebox.showerror("Choose another drive", "Saving to the same drive can destroy "
                                 "the videos you are recovering.")
            return
        if sum(v["size"] for v in picked) > shutil.disk_usage(folder).free:
            messagebox.showerror("Not enough space", "Choose fewer videos or a bigger drive.")
            return
        busy["on"] = True

        def copy():
            saved, failed = 0, 0
            for number, item in enumerate(picked, 1):
                events.put(("status", f"Saving {number} of {len(picked)}..."))
                try:
                    vol = Volume("\\\\.\\" + item["drive"], sys.maxsize)
                    try:
                        first = item["runs"][0][0]
                        name = clean_name(item["name"]) if item["name"] else \
                            f"{item['drive'][0]}_{first}.{item['kind']}"
                        ext = Extents(vol, item["runs"], item["size"])
                        with open(unique(folder, name), "wb") as out:
                            for part in range(0, item["size"], CHUNK):
                                want = min(CHUNK, item["size"] - part)
                                data = ext.read(part, want)
                                if len(data) != want:
                                    raise OSError("short read")
                                out.write(data)
                        saved += 1
                    finally:
                        vol.close()
                except OSError:
                    failed += 1
            events.put(("saved", f"Saved {saved} videos to {folder}. Failed: {failed}.", folder))

        threading.Thread(target=copy, daemon=True).start()

    ttk.Button(buttons, text="Scan", command=start).pack(side="left")
    ttk.Button(buttons, text="Stop", command=stop.set).pack(side="left", padx=6)
    ttk.Button(buttons, text="Select all",
               command=lambda: table.selection_set(table.get_children())).pack(side="left")
    ttk.Button(buttons, text="Recover selected...", command=recover).pack(side="right")
    bar.pack(fill="x", padx=10, pady=8)
    ttk.Label(root, textvariable=status, padding=(10, 0), wraplength=940).pack(anchor="w")
    table.pack(fill="both", expand=True, padx=10, pady=10)

    def poll():
        for _ in range(500):
            if events.empty():
                break
            event = events.get()
            if event[0] == "progress":
                _, letter, percent, left = event
                latest[letter] = (percent, left)
                bar["value"] = min(p for p, _ in latest.values())
                parts = [f"{d} {p:.1f}% ({int(t // 3600)}h {int(t % 3600 // 60)}m left)"
                         for d, (p, t) in sorted(latest.items())]
                status.set(f"Scanning {',  '.join(parts)}.  Found: "
                           f"{sum(1 for v in found_list if v['ok'])}")
            elif event[0] == "found":
                found_list.append(event[1])
                show(len(found_list) - 1)
            elif event[0] == "error":
                messagebox.showerror(f"Drive {event[1]}", event[2])
            elif event[0] == "status":
                status.set(event[1])
            elif event[0] == "done":
                busy["on"] = False
                good = sum(1 for v in found_list if v["ok"])
                gone = len(found_list) - good
                text = f"Scan ended. {good} recoverable."
                if gone:
                    text += (f" {gone} more deleted videos were found by name, but their data is "
                             "overwritten or erased (tick 'Show unrecoverable' to see them).")
                status.set(text + " Select videos, then Recover selected.")
            elif event[0] == "saved":
                busy["on"] = False
                status.set(event[1])
                os.startfile(event[2])
        root.after(200, poll)

    poll()
    root.mainloop()


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This app runs on Windows.")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                            f'"{os.path.abspath(__file__)}"', None, 1)
        sys.exit()
    main()
