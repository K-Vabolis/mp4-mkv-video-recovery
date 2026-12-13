# NTFS Video Recovery

A small, free Windows tool that looks for deleted videos on NTFS drives and
saves them to another drive. It is a single Python file with no dependencies
and only ever reads the drive it scans.

**Formats:** MP4, MOV, M4V, MKV, WebM

## How it searches

1. **Deleted-file records (the $MFT).** Finds videos by their original name,
   rebuilds files that were stored in several pieces, and reports how much of
   each file has since been overwritten.
2. **Signature search of free space.** Checks every 512-byte sector for video
   headers, then walks the file's internal structure so false hits are rare.
3. **Damaged videos.** Lists videos that are cut off or partly blank but still
   play up to the damage, including crashed MKV recordings.

Each result gets a Condition label (Intact, Cut off, % of data not reused).
Videos whose data is gone are hidden unless you tick "Show unrecoverable".

## Use

1. Install Python 3.9 or newer for Windows.
2. Double-click `video_recovery.pyw` and accept the administrator prompt.
3. Tick the drive(s) and formats, then press Scan.
4. Select videos, press Recover selected, and choose a folder on a
   **different drive** from the one you are scanning.

Stop using the affected drive as soon as you notice files are missing. Every
write can destroy what you want back.

## Limits (please read)

- **SSDs with TRIM** usually wipe deleted data within moments. No tool can
  recover it, including this one, TestDisk and PhotoRec. Check the Recycle
  Bin, File History, restore points and cloud backups first.
- NTFS only. Not exFAT, FAT32, ReFS, BitLocker-locked, cloud or virtual drives.
- Carved videos (found without a name) must be stored in one unbroken piece.
- Files whose fragmentation spills into extra records are skipped.
- Folder paths are not recovered, only file names.
- Tested on synthetic disk images only so far. Real-drive testing is limited,
  so compare against PhotoRec on anything important.

## Safety

Read-only on the scanned drive. It refuses to save onto the drive you are
recovering from.

## License

Unlicense
