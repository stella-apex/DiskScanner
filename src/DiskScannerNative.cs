using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;
using Microsoft.VisualBasic.FileIO;

[assembly: AssemblyTitle("DiskScanner")]
[assembly: AssemblyDescription("Ultra-fast native Windows disk & UNC file server space analyzer")]
[assembly: AssemblyProduct("DiskScanner")]
[assembly: AssemblyCompany("stella-apex")]
[assembly: AssemblyCopyright("Copyright (c) 2026 stella-apex")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace DiskScannerNative
{
    // =========================================================================
    // Win32 Native P/Invoke
    // =========================================================================
    internal static class NativeMethods
    {
        public const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
        public const uint FILE_ATTRIBUTE_READONLY = 0x1;
        public const uint FILE_ATTRIBUTE_HIDDEN = 0x2;
        public const uint FILE_ATTRIBUTE_SYSTEM = 0x4;
        public const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        public const uint FO_DELETE = 0x0003;
        public const ushort FOF_SILENT = 0x0004;
        public const ushort FOF_NOCONFIRMATION = 0x0010;
        public const ushort FOF_ALLOWUNDO = 0x0040;
        public const ushort FOF_NOERRORUI = 0x0400;
        public const uint FIND_FIRST_EX_LARGE_FETCH = 0x00000002;
        public const uint FILE_LIST_DIRECTORY = 0x0001;
        public const uint FILE_SHARE_ALL = 0x07;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
        public const uint GENERIC_READ = 0x80000000;
        public const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
        public const uint FSCTL_GET_NTFS_VOLUME_DATA = 0x00090064;
        public const int STATUS_SUCCESS = 0;
        public const int STATUS_NO_MORE_FILES = unchecked((int)0x80000006);
        public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        public struct NTFS_VOLUME_DATA_BUFFER
        {
            public long VolumeSerialNumber;
            public long NumberSectors;
            public long TotalClusters;
            public long FreeClusters;
            public long TotalReserved;
            public uint BytesPerSector;
            public uint BytesPerCluster;
            public uint BytesPerFileRecordSegment;
            public uint ClustersPerFileRecordSegment;
            public long MftValidDataLength;
            public long MftStartLcn;
            public long Mft2StartLcn;
            public long MftZoneStart;
            public long MftZoneEnd;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            int nInBufferSize,
            out NTFS_VOLUME_DATA_BUFFER lpOutBuffer,
            int nOutBufferSize,
            out int lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetFilePointerEx(
            IntPtr hFile,
            long liDistanceToMove,
            out long lpNewFilePointer,
            uint dwMoveMethod);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ReadFile(
            IntPtr hFile,
            IntPtr lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [StructLayout(LayoutKind.Sequential)]
        public struct IO_STATUS_BLOCK
        {
            public IntPtr Status;
            public IntPtr Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct STORAGE_PROPERTY_QUERY
        {
            public uint PropertyId;
            public uint QueryType;
            public uint AdditionalParameters;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct DEVICE_SEEK_PENALTY_DESCRIPTOR
        {
            public uint Version;
            public uint Size;
            [MarshalAs(UnmanagedType.U1)]
            public bool IncursSeekPenalty;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            ref STORAGE_PROPERTY_QUERY lpInBuffer,
            int nInBufferSize,
            out DEVICE_SEEK_PENALTY_DESCRIPTOR lpOutBuffer,
            int nOutBufferSize,
            out int lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("ntdll.dll")]
        public static extern int NtQueryDirectoryFile(
            IntPtr FileHandle,
            IntPtr Event,
            IntPtr ApcRoutine,
            IntPtr ApcContext,
            out IO_STATUS_BLOCK IoStatusBlock,
            IntPtr FileInformation,
            uint Length,
            int FileInformationClass,
            [MarshalAs(UnmanagedType.U1)] bool ReturnSingleEntry,
            IntPtr FileName,
            [MarshalAs(UnmanagedType.U1)] bool RestartScan);

        public enum FINDEX_INFO_LEVELS
        {
            FindExInfoStandard = 0,
            FindExInfoBasic = 1
        }

        public enum FINDEX_SEARCH_OPS
        {
            FindExSearchNameMatch = 0
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr FindFirstFileExW(
            string lpFileName,
            FINDEX_INFO_LEVELS fInfoLevelId,
            out WIN32_FIND_DATAW lpFindFileData,
            FINDEX_SEARCH_OPS fSearchOp,
            IntPtr lpSearchFilter,
            uint dwAdditionalFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindNextFileW(
            IntPtr hFindFile,
            out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindClose(IntPtr hFindFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeleteFileW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool RemoveDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetFileAttributesW(string lpFileName, uint dwFileAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct SHFILEOPSTRUCTW
        {
            public IntPtr hwnd;
            public uint wFunc;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pFrom;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pTo;
            public ushort fFlags;
            [MarshalAs(UnmanagedType.Bool)]
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string lpszProgressTitle;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        public static extern int SHFileOperationW(ref SHFILEOPSTRUCTW lpFileOp);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        public static extern int SHCreateItemFromParsingName(
            string pszPath,
            IntPtr pbc,
            ref Guid riid,
            [MarshalAs(UnmanagedType.Interface)] out IShellItem ppv);
    }

    // Modern Windows Explorer-style Folder Picker (IFileDialog + FOS_PICKFOLDERS)
    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IShellItem
    {
        void Slot0();
        void Slot1();
        void GetDisplayName(uint sigdnName, [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
    }

    [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IModernFileDialog
    {
        [PreserveSig] int Show(IntPtr hwndOwner);
        void Slot1();
        void Slot2();
        void Slot3();
        void Slot4();
        void Slot5();
        void SetOptions(uint fos);
        void GetOptions(out uint pfos);
        void Slot8();
        void SetFolder(IShellItem psi);
        void Slot10();
        void Slot11();
        void Slot12();
        void Slot13();
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string pszTitle);
        void Slot15();
        void Slot16();
        void GetResult(out IShellItem ppsi);
    }

    internal static class ModernFolderPicker
    {
        private static readonly Guid ClsidFileOpenDialog = new Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7");
        private static readonly Guid IidShellItem = new Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe");
        private const uint FosPickFolders = 0x00000020;
        private const uint FosForceFileSystem = 0x00000040;
        private const uint FosPathMustExist = 0x00000800;
        private const uint SigdnFileSysPath = 0x80058000;

        public static string PickFolder(IWin32Window owner, string title, string initialPath)
        {
            IModernFileDialog dlg = null;
            IShellItem resultItem = null;
            IShellItem initItem = null;
            try
            {
                Type t = Type.GetTypeFromCLSID(ClsidFileOpenDialog);
                dlg = (IModernFileDialog)Activator.CreateInstance(t);

                uint opts;
                dlg.GetOptions(out opts);
                dlg.SetOptions(opts | FosPickFolders | FosForceFileSystem | FosPathMustExist);
                if (!string.IsNullOrEmpty(title))
                    dlg.SetTitle(title);

                if (!string.IsNullOrEmpty(initialPath) && Directory.Exists(initialPath))
                {
                    Guid iid = IidShellItem;
                    if (NativeMethods.SHCreateItemFromParsingName(initialPath, IntPtr.Zero, ref iid, out initItem) == 0 && initItem != null)
                        dlg.SetFolder(initItem);
                }

                int hr = dlg.Show(owner != null ? owner.Handle : IntPtr.Zero);
                if (hr != 0) return null;

                dlg.GetResult(out resultItem);
                if (resultItem == null) return null;

                string path;
                resultItem.GetDisplayName(SigdnFileSysPath, out path);
                return path;
            }
            finally
            {
                if (resultItem != null) Marshal.ReleaseComObject(resultItem);
                if (initItem != null) Marshal.ReleaseComObject(initItem);
                if (dlg != null) Marshal.ReleaseComObject(dlg);
            }
        }
    }

    // =========================================================================
    // Data Model & Parallel Scanner Engine
    // =========================================================================
    internal struct NodeRecord
    {
        public int ParentId;
        public string Name;
        public long Size;
        public int FileCount;
        public int DirCount;
        public long LastWriteUnixMs;
        public bool IsDir;
    }

    internal struct DirWorkItem
    {
        public int DirId;
        public string FullPath;
    }

    internal sealed class ScanData
    {
        public string RootPath;
        public bool IsUnc;
        public long ElapsedMs;
        public int Threads;
        public long ErrorCount;
        public NodeRecord[] Nodes;
        public List<int>[] Children;
        public bool[] Deleted;

        public string GetFullPath(int nodeId)
        {
            if (nodeId <= 0) return Nodes[0].Name;
            var parts = new List<string>(8);
            int cur = nodeId;
            while (cur > 0)
            {
                parts.Add(Nodes[cur].Name);
                cur = Nodes[cur].ParentId;
            }
            parts.Reverse();
            string root = Nodes[0].Name;
            if (root.EndsWith("\\", StringComparison.Ordinal))
                return root + string.Join("\\", parts);
            return root + "\\" + string.Join("\\", parts);
        }

        public bool IsAncestor(int candidateAncestor, int nodeId)
        {
            int cur = Nodes[nodeId].ParentId;
            while (cur >= 0)
            {
                if (cur == candidateAncestor) return true;
                cur = Nodes[cur].ParentId;
            }
            return false;
        }

        public void MarkSubtreeDeleted(int nodeId)
        {
            if (Deleted[nodeId]) return;
            long deltaSize = Nodes[nodeId].Size;
            int deltaFiles = Nodes[nodeId].FileCount;
            int deltaDirs = Nodes[nodeId].DirCount + (Nodes[nodeId].IsDir ? 1 : 0);

            var stack = new Stack<int>();
            stack.Push(nodeId);
            while (stack.Count > 0)
            {
                int cur = stack.Pop();
                if (Deleted[cur]) continue;
                Deleted[cur] = true;
                var ch = Children[cur];
                if (ch != null)
                {
                    for (int i = 0; i < ch.Count; i++)
                        stack.Push(ch[i]);
                }
            }

            int p = Nodes[nodeId].ParentId;
            while (p >= 0)
            {
                Nodes[p].Size = Math.Max(0L, Nodes[p].Size - deltaSize);
                Nodes[p].FileCount = Math.Max(0, Nodes[p].FileCount - deltaFiles);
                Nodes[p].DirCount = Math.Max(0, Nodes[p].DirCount - deltaDirs);
                p = Nodes[p].ParentId;
            }
        }
    }

    internal struct ScanProgress
    {
        public long ElapsedMs;
        public long ScannedFiles;
        public long CompletedDirs;
        public long DiscoveredDirs;
        public long ScannedBytes;
        public long EstimatedTotalBytes;
        public long ErrorCount;
        public string CurrentPath;
        public string StorageKind;
        public int Threads;
    }

    internal static class NtfsMftScanner
    {
        private struct MftExtent
        {
            public long Lcn;
            public long ClusterCount;
        }

        private struct MftEntry
        {
            public bool InUse;
            public bool IsDir;
            public bool IsReparse;
            public int ParentFrn;
            public string Name;
            public byte NameSpace;
            public long Size;
            public long LastWriteUnixMs;
        }

        private static readonly long EpochTicks = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;

        public static unsafe ScanData TryScanVolume(
            string normalizedRoot,
            CancellationToken ct,
            Action<ScanProgress> onProgress)
        {
            // Only for local NTFS drive roots (e.g. C:\, K:\) when running as Admin
            if (normalizedRoot.Length != 3 || normalizedRoot[1] != ':' || normalizedRoot[2] != '\\')
                return null;
            if (!ScannerEngine.IsAdministrator())
                return null;

            string driveLetter = normalizedRoot.Substring(0, 1).ToUpperInvariant();
            try
            {
                var di = new DriveInfo(driveLetter);
                if (!di.IsReady || !string.Equals(di.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                    return null;
            }
            catch { return null; }

            string volPath = @"\\.\" + driveLetter + ":";
            IntPtr hVol = NativeMethods.CreateFileW(
                volPath,
                NativeMethods.GENERIC_READ,
                NativeMethods.FILE_SHARE_ALL,
                IntPtr.Zero,
                NativeMethods.OPEN_EXISTING,
                NativeMethods.FILE_FLAG_SEQUENTIAL_SCAN,
                IntPtr.Zero);
            if (hVol == NativeMethods.INVALID_HANDLE_VALUE)
                return null;

            var sw = Stopwatch.StartNew();
            IntPtr chunkBuf = IntPtr.Zero;
            IntPtr rec0Buf = IntPtr.Zero;

            try
            {
                NativeMethods.NTFS_VOLUME_DATA_BUFFER volData;
                int bytesRet;
                if (!NativeMethods.DeviceIoControl(
                    hVol,
                    NativeMethods.FSCTL_GET_NTFS_VOLUME_DATA,
                    IntPtr.Zero, 0,
                    out volData, Marshal.SizeOf(typeof(NativeMethods.NTFS_VOLUME_DATA_BUFFER)),
                    out bytesRet, IntPtr.Zero))
                {
                    return null;
                }

                uint bytesPerSector = volData.BytesPerSector;
                uint bytesPerCluster = volData.BytesPerCluster;
                uint recSize = volData.BytesPerFileRecordSegment;
                if (bytesPerSector == 0 || bytesPerCluster == 0 || recSize < 512 || (recSize % bytesPerSector) != 0)
                    return null;

                long totalRecordsLong = volData.MftValidDataLength / recSize;
                if (totalRecordsLong <= 16 || totalRecordsLong > 30000000L)
                    return null;
                int totalRecords = (int)totalRecordsLong;

                // Read Record 0 ($MFT) to get exact data runs (extents)
                uint rec0ReadSize = Math.Max(bytesPerCluster, recSize);
                rec0Buf = Marshal.AllocHGlobal((int)rec0ReadSize);
                long rec0Offset = volData.MftStartLcn * bytesPerCluster;
                long newPos;
                uint bytesRead;
                if (!NativeMethods.SetFilePointerEx(hVol, rec0Offset, out newPos, 0) ||
                    !NativeMethods.ReadFile(hVol, rec0Buf, rec0ReadSize, out bytesRead, IntPtr.Zero) ||
                    bytesRead < recSize)
                {
                    return null;
                }

                byte* r0 = (byte*)rec0Buf.ToPointer();
                if (*(uint*)r0 != 0x454C4946u) return null; // "FILE"
                if (!ApplyUsaFixup(r0, (int)recSize, (int)bytesPerSector)) return null;

                var extents = ParseRecord0Extents(r0, (int)recSize);
                if (extents == null || extents.Count == 0)
                    return null;

                var entries = new MftEntry[totalRecords];
                var extDataSizes = new Dictionary<int, long>();

                // Stream-read MFT extents in 4 MB aligned chunks
                long chunkClusters = Math.Max(1L, (4L * 1024 * 1024) / bytesPerCluster);
                int chunkBytes = (int)(chunkClusters * bytesPerCluster);
                chunkBuf = Marshal.AllocHGlobal(chunkBytes);
                byte* bufPtr = (byte*)chunkBuf.ToPointer();

                int currentFrn = 0;
                long scannedFiles = 0;
                long scannedDirs = 0;
                long scannedBytes = 0;
                long lastProgressMs = 0;

                for (int eIdx = 0; eIdx < extents.Count && currentFrn < totalRecords; eIdx++)
                {
                    var ext = extents[eIdx];
                    long remClusters = ext.ClusterCount;
                    long curLcn = ext.Lcn;

                    while (remClusters > 0 && currentFrn < totalRecords)
                    {
                        ct.ThrowIfCancellationRequested();

                        long toReadClusters = Math.Min(remClusters, chunkClusters);
                        uint toReadBytes = (uint)(toReadClusters * bytesPerCluster);
                        long byteOffset = curLcn * bytesPerCluster;

                        if (!NativeMethods.SetFilePointerEx(hVol, byteOffset, out newPos, 0) ||
                            !NativeMethods.ReadFile(hVol, chunkBuf, toReadBytes, out bytesRead, IntPtr.Zero) ||
                            bytesRead == 0)
                        {
                            return null;
                        }

                        int recsInChunk = (int)(bytesRead / recSize);
                        for (int r = 0; r < recsInChunk && currentFrn < totalRecords; r++, currentFrn++)
                        {
                            byte* rec = bufPtr + (r * (int)recSize);
                            if (*(uint*)rec != 0x454C4946u) continue; // "FILE"

                            ushort flags = *(ushort*)(rec + 22);
                            if ((flags & 0x01) == 0) continue; // Not in use

                            if (!ApplyUsaFixup(rec, (int)recSize, (int)bytesPerSector)) continue;

                            ulong baseRef = *(ulong*)(rec + 32) & 0x0000FFFFFFFFFFFFUL;
                            bool isDir = (flags & 0x02) != 0;

                            if (baseRef != 0)
                            {
                                // Extension record: capture unnamed $DATA size if present
                                long extSize = ExtractUnnamedDataSize(rec, (int)recSize);
                                if (extSize > 0 && baseRef < (ulong)totalRecords)
                                {
                                    int bFrn = (int)baseRef;
                                    long prev;
                                    if (!extDataSizes.TryGetValue(bFrn, out prev) || extSize > prev)
                                        extDataSizes[bFrn] = extSize;
                                }
                                continue;
                            }

                            ParseBaseRecord(rec, (int)recSize, isDir, ref entries[currentFrn]);
                            if (entries[currentFrn].InUse)
                            {
                                if (isDir) scannedDirs++;
                                else
                                {
                                    scannedFiles++;
                                    scannedBytes += entries[currentFrn].Size;
                                }
                            }
                        }

                        curLcn += toReadClusters;
                        remClusters -= toReadClusters;

                        long nowMs = sw.ElapsedMilliseconds;
                        if (onProgress != null && nowMs - lastProgressMs >= 80)
                        {
                            lastProgressMs = nowMs;
                            onProgress(new ScanProgress
                            {
                                ElapsedMs = nowMs,
                                ScannedFiles = scannedFiles,
                                CompletedDirs = currentFrn,
                                DiscoveredDirs = totalRecords,
                                ScannedBytes = scannedBytes,
                                EstimatedTotalBytes = 0, // Use exact MFT record % (currentFrn / totalRecords)
                                ErrorCount = 0,
                                CurrentPath = string.Format("NTFS $MFT 直読み中 ({0:N0} / {1:N0} レコード)", currentFrn, totalRecords),
                                StorageKind = "NTFS MFT",
                                Threads = 1
                            });
                        }
                    }
                }

                // Merge extension record sizes
                foreach (var kv in extDataSizes)
                {
                    if (entries[kv.Key].InUse && !entries[kv.Key].IsDir && kv.Value > entries[kv.Key].Size)
                        entries[kv.Key].Size = kv.Value;
                }

                ct.ThrowIfCancellationRequested();

                // Build parent -> children map from FRN 5 (NTFS root directory)
                if (totalRecords <= 5 || !entries[5].InUse)
                    return null;

                var frnChildren = new Dictionary<int, List<int>>(Math.Max(1024, (int)scannedDirs));
                for (int frn = 16; frn < totalRecords; frn++)
                {
                    if (!entries[frn].InUse || string.IsNullOrEmpty(entries[frn].Name)) continue;
                    int pFrn = entries[frn].ParentFrn;
                    if (pFrn < 0 || pFrn >= totalRecords || pFrn == frn) continue;
                    if (!entries[pFrn].InUse || !entries[pFrn].IsDir) continue;
                    List<int> list;
                    if (!frnChildren.TryGetValue(pFrn, out list))
                    {
                        list = new List<int>(8);
                        frnChildren[pFrn] = list;
                    }
                    list.Add(frn);
                }

                // BFS from FRN 5 to produce contiguous NodeRecord[] (parent Id < child Id guaranteed)
                var nodesList = new List<NodeRecord>((int)Math.Min(int.MaxValue, scannedFiles + scannedDirs + 16));
                nodesList.Add(new NodeRecord
                {
                    ParentId = -1,
                    Name = normalizedRoot,
                    Size = 0,
                    FileCount = 0,
                    DirCount = 0,
                    LastWriteUnixMs = entries[5].LastWriteUnixMs,
                    IsDir = true
                });

                var bfs = new Queue<KeyValuePair<int, int>>(); // (frn, nodeId)
                bfs.Enqueue(new KeyValuePair<int, int>(5, 0));

                while (bfs.Count > 0)
                {
                    var cur = bfs.Dequeue();
                    List<int> chFrns;
                    if (!frnChildren.TryGetValue(cur.Key, out chFrns)) continue;

                    for (int i = 0; i < chFrns.Count; i++)
                    {
                        int cFrn = chFrns[i];
                        var e = entries[cFrn];
                        if (e.IsReparse) continue; // Skip junctions/symlinks to match normal scanner

                        int newId = nodesList.Count;
                        nodesList.Add(new NodeRecord
                        {
                            ParentId = cur.Value,
                            Name = e.Name,
                            Size = e.IsDir ? 0L : e.Size,
                            FileCount = e.IsDir ? 0 : 1,
                            DirCount = 0,
                            LastWriteUnixMs = e.LastWriteUnixMs,
                            IsDir = e.IsDir
                        });

                        if (e.IsDir)
                            bfs.Enqueue(new KeyValuePair<int, int>(cFrn, newId));
                    }
                }

                int count = nodesList.Count;
                var arr = nodesList.ToArray();
                var children = new List<int>[count];

                for (int i = 1; i < count; i++)
                {
                    int p = arr[i].ParentId;
                    if (children[p] == null) children[p] = new List<int>();
                    children[p].Add(i);
                }
                for (int i = count - 1; i > 0; i--)
                {
                    int p = arr[i].ParentId;
                    arr[p].Size += arr[i].Size;
                    arr[p].FileCount += arr[i].FileCount;
                    arr[p].DirCount += arr[i].DirCount + (arr[i].IsDir ? 1 : 0);
                }

                sw.Stop();

                return new ScanData
                {
                    RootPath = normalizedRoot,
                    IsUnc = false,
                    ElapsedMs = sw.ElapsedMilliseconds,
                    Threads = 1,
                    ErrorCount = 0,
                    Nodes = arr,
                    Children = children,
                    Deleted = new bool[count]
                };
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                return null;
            }
            finally
            {
                if (chunkBuf != IntPtr.Zero) Marshal.FreeHGlobal(chunkBuf);
                if (rec0Buf != IntPtr.Zero) Marshal.FreeHGlobal(rec0Buf);
                NativeMethods.CloseHandle(hVol);
            }
        }

        private static unsafe bool ApplyUsaFixup(byte* rec, int recSize, int sectorSize)
        {
            ushort usaOffset = *(ushort*)(rec + 4);
            ushort usaCount = *(ushort*)(rec + 6);
            if (usaCount < 2 || usaOffset + usaCount * 2 > recSize) return false;
            ushort usn = *(ushort*)(rec + usaOffset);
            for (int i = 1; i < usaCount; i++)
            {
                int pos = i * sectorSize - 2;
                if (pos < 0 || pos + 2 > recSize) return false;
                if (*(ushort*)(rec + pos) != usn) return false;
                *(ushort*)(rec + pos) = *(ushort*)(rec + usaOffset + i * 2);
            }
            return true;
        }

        private static unsafe List<MftExtent> ParseRecord0Extents(byte* rec, int recSize)
        {
            int off = *(ushort*)(rec + 20);
            while (off > 0 && off + 16 <= recSize)
            {
                uint type = *(uint*)(rec + off);
                if (type == 0xFFFFFFFFu) break;
                int attrLen = *(int*)(rec + off + 4);
                if (attrLen <= 0 || off + attrLen > recSize) break;

                // If Record 0 uses $ATTRIBUTE_LIST (0x20), fall back to normal scanner for safety
                if (type == 0x20u) return null;

                if (type == 0x80u && rec[off + 9] == 0 && rec[off + 8] != 0) // Unnamed non-resident $DATA
                {
                    int runOff = *(ushort*)(rec + off + 32);
                    if (runOff <= 0 || runOff >= attrLen) return null;

                    var list = new List<MftExtent>();
                    byte* p = rec + off + runOff;
                    byte* end = rec + off + attrLen;
                    long curLcn = 0;

                    while (p < end && *p != 0)
                    {
                        byte hdr = *p++;
                        int lenBytes = hdr & 0x0F;
                        int offBytes = (hdr >> 4) & 0x0F;
                        if (lenBytes == 0 || p + lenBytes + offBytes > end) break;

                        long runLen = 0;
                        for (int i = 0; i < lenBytes; i++)
                            runLen |= ((long)p[i]) << (i * 8);
                        p += lenBytes;

                        long runDelta = 0;
                        for (int i = 0; i < offBytes; i++)
                            runDelta |= ((long)p[i]) << (i * 8);
                        if (offBytes > 0 && (p[offBytes - 1] & 0x80) != 0)
                        {
                            for (int i = offBytes; i < 8; i++)
                                runDelta |= 0xFFL << (i * 8);
                        }
                        p += offBytes;

                        curLcn += runDelta;
                        if (offBytes > 0 && runLen > 0)
                            list.Add(new MftExtent { Lcn = curLcn, ClusterCount = runLen });
                    }
                    return list;
                }

                off += attrLen;
            }
            return null;
        }

        private static unsafe long ExtractUnnamedDataSize(byte* rec, int recSize)
        {
            int off = *(ushort*)(rec + 20);
            while (off > 0 && off + 16 <= recSize)
            {
                uint type = *(uint*)(rec + off);
                if (type == 0xFFFFFFFFu) break;
                int attrLen = *(int*)(rec + off + 4);
                if (attrLen <= 0 || off + attrLen > recSize) break;

                if (type == 0x80u && rec[off + 9] == 0)
                {
                    if (rec[off + 8] == 0)
                    {
                        if (off + 24 <= recSize)
                            return *(uint*)(rec + off + 16);
                    }
                    else
                    {
                        if (off + 56 <= recSize && *(long*)(rec + off + 16) == 0) // LowestVCN == 0
                        {
                            long sz = *(long*)(rec + off + 48);
                            return sz > 0 ? sz : 0;
                        }
                    }
                }
                off += attrLen;
            }
            return 0;
        }

        private static unsafe void ParseBaseRecord(byte* rec, int recSize, bool isDir, ref MftEntry entry)
        {
            entry.InUse = true;
            entry.IsDir = isDir;
            entry.ParentFrn = -1;
            entry.NameSpace = 2; // DOS lowest priority

            int off = *(ushort*)(rec + 20);
            while (off > 0 && off + 16 <= recSize)
            {
                uint type = *(uint*)(rec + off);
                if (type == 0xFFFFFFFFu) break;
                int attrLen = *(int*)(rec + off + 4);
                if (attrLen <= 0 || off + attrLen > recSize) break;

                byte nonRes = rec[off + 8];
                if (type == 0x10u && nonRes == 0) // $STANDARD_INFORMATION
                {
                    int valOff = *(ushort*)(rec + off + 20);
                    if (off + valOff + 16 <= recSize)
                    {
                        long rawWrite = *(long*)(rec + off + valOff + 8);
                        entry.LastWriteUnixMs = RawFtToUnixMs(rawWrite);
                    }
                }
                else if (type == 0x30u && nonRes == 0) // $FILE_NAME
                {
                    int valOff = *(ushort*)(rec + off + 20);
                    int content = off + valOff;
                    if (content + 66 <= recSize)
                    {
                        byte ns = rec[content + 65];
                        int nameLen = rec[content + 64];
                        if (nameLen > 0 && content + 66 + nameLen * 2 <= recSize)
                        {
                            // Prefer Win32 (1) / Win32&DOS (3) / POSIX (0) over DOS-only (2)
                            if (entry.Name == null || (entry.NameSpace == 2 && ns != 2))
                            {
                                ulong parentRef = *(ulong*)(rec + content) & 0x0000FFFFFFFFFFFFUL;
                                entry.ParentFrn = (int)parentRef;
                                entry.NameSpace = ns;
                                entry.Name = new string((char*)(rec + content + 66), 0, nameLen);
                                uint fileAttrs = *(uint*)(rec + content + 56);
                                if ((fileAttrs & NativeMethods.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                                    entry.IsReparse = true;
                            }
                        }
                    }
                }
                else if (type == 0x80u && rec[off + 9] == 0 && !isDir) // Unnamed $DATA
                {
                    if (nonRes == 0)
                    {
                        if (off + 24 <= recSize)
                            entry.Size = *(uint*)(rec + off + 16);
                    }
                    else
                    {
                        if (off + 56 <= recSize && *(long*)(rec + off + 16) == 0) // LowestVCN == 0
                        {
                            long sz = *(long*)(rec + off + 48);
                            if (sz > 0) entry.Size = sz;
                        }
                    }
                }
                else if (type == 0xC0u) // $REPARSE_POINT
                {
                    entry.IsReparse = true;
                }

                off += attrLen;
            }
        }

        private static long RawFtToUnixMs(long fileTime)
        {
            if (fileTime <= 0) return 0;
            long ticks = fileTime + 504911232000000000L;
            long diff = ticks - EpochTicks;
            if (diff <= 0) return 0;
            return diff / 10000L;
        }
    }

    internal static class ScannerEngine
    {
        private static readonly long EpochTicks = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;

        private static bool? TryDetectHasSeekPenalty(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 2 || path[1] != ':') return null;
            string volPath = @"\\.\" + char.ToUpperInvariant(path[0]) + ":";
            IntPtr h = NativeMethods.CreateFileW(
                volPath,
                0, // metadata-only access, works without Admin
                NativeMethods.FILE_SHARE_ALL,
                IntPtr.Zero,
                NativeMethods.OPEN_EXISTING,
                0,
                IntPtr.Zero);
            if (h == NativeMethods.INVALID_HANDLE_VALUE) return null;
            try
            {
                var query = new NativeMethods.STORAGE_PROPERTY_QUERY
                {
                    PropertyId = 7, // StorageDeviceSeekPenaltyProperty
                    QueryType = 0   // PropertyStandardQuery
                };
                NativeMethods.DEVICE_SEEK_PENALTY_DESCRIPTOR desc;
                int bytesReturned;
                if (NativeMethods.DeviceIoControl(
                    h,
                    NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY,
                    ref query,
                    Marshal.SizeOf(query),
                    out desc,
                    Marshal.SizeOf(typeof(NativeMethods.DEVICE_SEEK_PENALTY_DESCRIPTOR)),
                    out bytesReturned,
                    IntPtr.Zero))
                {
                    return desc.IncursSeekPenalty;
                }
            }
            catch { }
            finally
            {
                NativeMethods.CloseHandle(h);
            }
            return null;
        }

        private static long TryGetDriveUsedBytesIfRoot(string normalizedRoot)
        {
            if (normalizedRoot.Length == 3 && normalizedRoot[1] == ':' && normalizedRoot[2] == '\\')
            {
                try
                {
                    var di = new DriveInfo(normalizedRoot.Substring(0, 1));
                    if (di.IsReady)
                        return Math.Max(0L, di.TotalSize - di.AvailableFreeSpace);
                }
                catch { }
            }
            return 0L;
        }

        private struct LocalDirEntry
        {
            public int Id;
            public NodeRecord Rec;
        }

        private static bool IsNetworkDrivePath(string normalizedRoot)
        {
            if (normalizedRoot.StartsWith(@"\\", StringComparison.Ordinal))
                return true;
            if (normalizedRoot.Length >= 2 && normalizedRoot[1] == ':')
            {
                try
                {
                    var di = new DriveInfo(normalizedRoot.Substring(0, 1));
                    return di.DriveType == DriveType.Network;
                }
                catch { }
            }
            return false;
        }

        private static bool IsNtfsRootDrive(string normalizedRoot)
        {
            if (normalizedRoot.Length != 3 || normalizedRoot[1] != ':' || normalizedRoot[2] != '\\')
                return false;
            try
            {
                var di = new DriveInfo(normalizedRoot.Substring(0, 1));
                return di.IsReady && string.Equals(di.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        public static unsafe ScanData Scan(
            string targetPath,
            int requestedThreads,
            CancellationToken ct,
            Action<ScanProgress> onProgress)
        {
            string normalizedRoot = targetPath.Trim().Trim('"');
            if (normalizedRoot.Length == 2 && normalizedRoot[1] == ':')
                normalizedRoot += "\\";

            bool isUnc = normalizedRoot.StartsWith(@"\\", StringComparison.Ordinal);
            normalizedRoot = normalizedRoot.TrimEnd('\\');
            if (normalizedRoot.Length == 2 && normalizedRoot[1] == ':')
                normalizedRoot += "\\";

            if (isUnc && normalizedRoot.Length < 3)
                throw new ArgumentException("無効な UNC パスです: " + targetPath);

            bool isNetwork = IsNetworkDrivePath(normalizedRoot);

            string extRoot = ToExtendedPath(normalizedRoot);
            uint rootAttrs = NativeMethods.GetFileAttributesW(extRoot);
            if (rootAttrs == 0xFFFFFFFF)
                throw new DirectoryNotFoundException("パスが見つからないかアクセスできません: " + normalizedRoot);
            if ((rootAttrs & NativeMethods.FILE_ATTRIBUTE_DIRECTORY) == 0)
                throw new ArgumentException("指定されたパスはフォルダではありません: " + normalizedRoot);

            // Fast path: Direct NTFS $MFT sequential scan when elevated on local NTFS drive root
            if (!isNetwork)
            {
                var mftResult = NtfsMftScanner.TryScanVolume(normalizedRoot, ct, onProgress);
                if (mftResult != null)
                    return mftResult;
            }

            string storageKind = isNetwork ? "NAS/SMB" : "Local";
            int threads = requestedThreads;
            if (threads <= 0)
            {
                if (isNetwork)
                {
                    // Saturate SMB2/SMB3 credit window to hide network RTT
                    threads = 64;
                }
                else
                {
                    bool? isHdd = TryDetectHasSeekPenalty(normalizedRoot);
                    if (isHdd == true)
                    {
                        storageKind = "HDD";
                        threads = 4; // Avoid mechanical head thrashing on HDD
                    }
                    else if (isHdd == false)
                    {
                        storageKind = "SSD";
                        threads = Math.Min(24, Math.Max(8, Environment.ProcessorCount * 2));
                    }
                    else
                    {
                        threads = Math.Min(16, Math.Max(8, Environment.ProcessorCount));
                    }
                }
            }
            if (threads > 256) threads = 256;

            if (!isNetwork && !IsAdministrator() && IsNtfsRootDrive(normalizedRoot))
            {
                storageKind += " (管理者でMFT超高速可)";
            }

            long estimatedTotalBytes = TryGetDriveUsedBytesIfRoot(normalizedRoot);

            var sw = Stopwatch.StartNew();
            // Use LIFO stack (DFS locality) so parallel threads stay within adjacent folders,
            // significantly improving NAS/SMB and HDD metadata/inode cache hit rates.
            var workStack = new ConcurrentStack<DirWorkItem>();
            workStack.Push(new DirWorkItem { DirId = 0, FullPath = extRoot });

            int nextDirId = 0;
            long pendingDirs = 1;
            long scannedFiles = 0;
            long completedDirs = 0;
            long discoveredDirs = 1;
            long totalBytes = 0;
            long errorCount = 0;
            string currentPath = normalizedRoot;

            var threadDirs = new List<LocalDirEntry>[threads];
            var threadFiles = new List<NodeRecord>[threads];
            for (int t = 0; t < threads; t++)
            {
                threadDirs[t] = new List<LocalDirEntry>(1024);
                threadFiles[t] = new List<NodeRecord>(8192);
            }

            var doneEvent = new ManualResetEventSlim(false);
            var workAvailable = new SemaphoreSlim(1, int.MaxValue);
            var progressStop = new ManualResetEventSlim(false);

            var progressThread = new Thread(() =>
            {
                while (!progressStop.Wait(100))
                {
                    if (ct.IsCancellationRequested) break;
                    if (onProgress != null)
                    {
                        string displayPath = Volatile.Read(ref currentPath);
                        if (displayPath.StartsWith(@"\\?\UNC\", StringComparison.Ordinal))
                            displayPath = @"\\" + displayPath.Substring(8);
                        else if (displayPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                            displayPath = displayPath.Substring(4);

                        onProgress(new ScanProgress
                        {
                            ElapsedMs = sw.ElapsedMilliseconds,
                            ScannedFiles = Interlocked.Read(ref scannedFiles),
                            CompletedDirs = Interlocked.Read(ref completedDirs),
                            DiscoveredDirs = Interlocked.Read(ref discoveredDirs),
                            ScannedBytes = Interlocked.Read(ref totalBytes),
                            EstimatedTotalBytes = estimatedTotalBytes,
                            ErrorCount = Interlocked.Read(ref errorCount),
                            CurrentPath = displayPath,
                            StorageKind = storageKind,
                            Threads = threads
                        });
                    }
                }
            });
            progressThread.IsBackground = true;
            progressThread.Start();

            // On SMB/NAS: 64 KB matches SMB2 native MaxTransactSize (avoids oversized buffer clamp/fallback),
            // and FILE_FLAG_OPEN_REPARSE_POINT avoids extra server-side reparse checks on CREATE.
            uint openFlags = NativeMethods.FILE_FLAG_BACKUP_SEMANTICS | NativeMethods.FILE_FLAG_OPEN_REPARSE_POINT;
            if (!isNetwork) openFlags |= NativeMethods.FILE_FLAG_SEQUENTIAL_SCAN;
            int queryBufSize = isNetwork ? 65536 : 262144;

            using (ct.Register(() =>
            {
                doneEvent.Set();
                try { workAvailable.Release(threads + 1); } catch { }
            }))
            {
                var workers = new Thread[threads];
                for (int t = 0; t < threads; t++)
                {
                    int workerIdx = t;
                    workers[t] = new Thread(() =>
                    {
                        IntPtr rawBuf = Marshal.AllocHGlobal(queryBufSize);
                        var myDirs = threadDirs[workerIdx];
                        var myFiles = threadFiles[workerIdx];
                        int progressTick = 0;

                        try
                        {
                            while (!ct.IsCancellationRequested)
                            {
                                try { workAvailable.Wait(ct); }
                                catch (OperationCanceledException) { break; }

                                if (ct.IsCancellationRequested) break;

                                DirWorkItem item;
                                if (!workStack.TryPop(out item))
                                {
                                    if (Interlocked.Read(ref pendingDirs) == 0)
                                        break;
                                    continue;
                                }

                                if ((++progressTick & 7) == 0)
                                    Volatile.Write(ref currentPath, item.FullPath);

                                long dirFiles = 0;
                                int dirSubDirs = 0;
                                long dirBytes = 0;

                                IntPtr hDir = NativeMethods.CreateFileW(
                                    item.FullPath,
                                    NativeMethods.FILE_LIST_DIRECTORY,
                                    NativeMethods.FILE_SHARE_ALL,
                                    IntPtr.Zero,
                                    NativeMethods.OPEN_EXISTING,
                                    openFlags,
                                    IntPtr.Zero);

                                if (hDir == NativeMethods.INVALID_HANDLE_VALUE)
                                {
                                    Interlocked.Increment(ref errorCount);
                                }
                                else
                                {
                                    try
                                    {
                                        NativeMethods.IO_STATUS_BLOCK ioStatus;
                                        while (!ct.IsCancellationRequested)
                                        {
                                            int status = NativeMethods.NtQueryDirectoryFile(
                                                hDir,
                                                IntPtr.Zero,
                                                IntPtr.Zero,
                                                IntPtr.Zero,
                                                out ioStatus,
                                                rawBuf,
                                                (uint)queryBufSize,
                                                1, // FileDirectoryInformation
                                                false,
                                                IntPtr.Zero,
                                                false);

                                            if (status == NativeMethods.STATUS_NO_MORE_FILES)
                                                break;
                                            if (status != NativeMethods.STATUS_SUCCESS)
                                            {
                                                Interlocked.Increment(ref errorCount);
                                                break;
                                            }

                                            byte* basePtr = (byte*)rawBuf.ToPointer();
                                            int offset = 0;
                                            while (true)
                                            {
                                                byte* entry = basePtr + offset;
                                                int nextOffset = *(int*)entry;
                                                int nameByteLen = *(int*)(entry + 60);
                                                int charLen = nameByteLen >> 1;

                                                if (charLen > 0)
                                                {
                                                    char* namePtr = (char*)(entry + 64);
                                                    bool isDot = (charLen == 1 && namePtr[0] == '.') ||
                                                                 (charLen == 2 && namePtr[0] == '.' && namePtr[1] == '.');
                                                    if (!isDot)
                                                    {
                                                        uint attrs = *(uint*)(entry + 56);
                                                        if ((attrs & NativeMethods.FILE_ATTRIBUTE_REPARSE_POINT) == 0)
                                                        {
                                                            string name = new string(namePtr, 0, charLen);
                                                            long rawWriteTime = *(long*)(entry + 24);
                                                            long mtimeMs = RawFileTimeToUnixMs(rawWriteTime);
                                                            bool isDir = (attrs & NativeMethods.FILE_ATTRIBUTE_DIRECTORY) != 0;

                                                            if (isDir)
                                                            {
                                                                int childDirId = Interlocked.Increment(ref nextDirId);
                                                                dirSubDirs++;
                                                                myDirs.Add(new LocalDirEntry
                                                                {
                                                                    Id = childDirId,
                                                                    Rec = new NodeRecord
                                                                    {
                                                                        ParentId = item.DirId,
                                                                        Name = name,
                                                                        Size = 0,
                                                                        FileCount = 0,
                                                                        DirCount = 0,
                                                                        LastWriteUnixMs = mtimeMs,
                                                                        IsDir = true
                                                                    }
                                                                });
                                                                Interlocked.Increment(ref pendingDirs);
                                                                workStack.Push(new DirWorkItem
                                                                {
                                                                    DirId = childDirId,
                                                                    FullPath = CombinePath(item.FullPath, name)
                                                                });
                                                            }
                                                            else
                                                            {
                                                                long size = *(long*)(entry + 40);
                                                                if (size < 0) size = 0;
                                                                dirFiles++;
                                                                dirBytes += size;
                                                                myFiles.Add(new NodeRecord
                                                                {
                                                                    ParentId = item.DirId,
                                                                    Name = name,
                                                                    Size = size,
                                                                    FileCount = 1,
                                                                    DirCount = 0,
                                                                    LastWriteUnixMs = mtimeMs,
                                                                    IsDir = false
                                                                });
                                                            }
                                                        }
                                                    }
                                                }

                                                if (nextOffset == 0) break;
                                                offset += nextOffset;
                                            }
                                        }
                                    }
                                    finally
                                    {
                                        NativeMethods.CloseHandle(hDir);
                                    }
                                }

                                if (ct.IsCancellationRequested) break;

                                if (dirSubDirs > 0)
                                {
                                    Interlocked.Add(ref discoveredDirs, dirSubDirs);
                                    workAvailable.Release(dirSubDirs);
                                }
                                Interlocked.Increment(ref completedDirs);
                                if (dirFiles > 0) Interlocked.Add(ref scannedFiles, dirFiles);
                                if (dirBytes > 0) Interlocked.Add(ref totalBytes, dirBytes);

                                if (Interlocked.Decrement(ref pendingDirs) == 0)
                                {
                                    doneEvent.Set();
                                    workAvailable.Release(threads);
                                    break;
                                }
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(rawBuf);
                        }
                    });
                    workers[t].IsBackground = true;
                    workers[t].Start();
                }

                doneEvent.Wait();
                for (int t = 0; t < threads; t++)
                    workers[t].Join();
            }

            progressStop.Set();
            progressThread.Join();

            ct.ThrowIfCancellationRequested();

            // Merge lock-free per-thread results into contiguous NodeRecord[]
            // Dirs occupy [0 .. totalDirs-1] (ParentId < Id), Files occupy [totalDirs .. total-1]
            int totalDirs = nextDirId + 1;
            int totalFiles = 0;
            for (int t = 0; t < threads; t++) totalFiles += threadFiles[t].Count;

            int count = totalDirs + totalFiles;
            var arr = new NodeRecord[count];
            arr[0] = new NodeRecord
            {
                ParentId = -1,
                Name = normalizedRoot,
                Size = 0,
                FileCount = 0,
                DirCount = 0,
                LastWriteUnixMs = 0,
                IsDir = true
            };

            for (int t = 0; t < threads; t++)
            {
                var dl = threadDirs[t];
                for (int i = 0; i < dl.Count; i++)
                    arr[dl[i].Id] = dl[i].Rec;
            }

            int fileCursor = totalDirs;
            for (int t = 0; t < threads; t++)
            {
                var fl = threadFiles[t];
                for (int i = 0; i < fl.Count; i++)
                    arr[fileCursor++] = fl[i];
            }

            var children = new List<int>[count];
            for (int i = 1; i < count; i++)
            {
                int p = arr[i].ParentId;
                if (children[p] == null) children[p] = new List<int>();
                children[p].Add(i);
            }
            for (int i = count - 1; i > 0; i--)
            {
                int p = arr[i].ParentId;
                arr[p].Size += arr[i].Size;
                arr[p].FileCount += arr[i].FileCount;
                arr[p].DirCount += arr[i].DirCount + (arr[i].IsDir ? 1 : 0);
            }

            sw.Stop();

            return new ScanData
            {
                RootPath = normalizedRoot,
                IsUnc = isNetwork,
                ElapsedMs = sw.ElapsedMilliseconds,
                Threads = threads,
                ErrorCount = errorCount,
                Nodes = arr,
                Children = children,
                Deleted = new bool[count]
            };
        }

        public static bool IsAdministrator()
        {
            try
            {
                using (var id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        private static string DescribeWin32Error(int code)
        {
            switch (code)
            {
                case 2: return "ファイルが見つかりません (Win32: 2)";
                case 3: return "パスが見つかりません (Win32: 3)";
                case 5: return "アクセスが拒否されました（管理者権限が必要な場合があります / Win32: 5）";
                case 32: return "他のアプリがこのファイルを使用中です (Win32: 32)";
                case 33: return "別のプロセスによりロックされています (Win32: 33)";
                case 145: return "フォルダが空ではありません（内部に使用中のファイルがあります / Win32: 145）";
                case 206: return "パスが長すぎます (Win32: 206)";
                default: return "Win32 エラー " + code;
            }
        }

        private static bool IsTransientDeleteError(int code)
        {
            return code == 5 || code == 32 || code == 33 || code == 145;
        }

        public static void DeleteTarget(string target, bool useRecycle)
        {
            bool isUnc = target.StartsWith(@"\\", StringComparison.Ordinal);
            string extPath = ToExtendedPath(target);
            uint attrs = NativeMethods.GetFileAttributesW(extPath);
            if (attrs == 0xFFFFFFFF)
                throw new FileNotFoundException("対象が見つかりません: " + target);

            bool isDir = (attrs & NativeMethods.FILE_ATTRIBUTE_DIRECTORY) != 0;

            if (useRecycle && !isUnc)
            {
                if (target.Length >= 248)
                {
                    throw new IOException("パスが長すぎるためごみ箱へ移動できません（「完全に削除」を使用してください）");
                }

                // Clear read-only flag on target if set, so Shell recycle doesn't fail or prompt
                if ((attrs & (NativeMethods.FILE_ATTRIBUTE_READONLY | NativeMethods.FILE_ATTRIBUTE_SYSTEM)) != 0)
                {
                    NativeMethods.SetFileAttributesW(extPath, attrs & ~(NativeMethods.FILE_ATTRIBUTE_READONLY | NativeMethods.FILE_ATTRIBUTE_SYSTEM));
                }

                int lastErr = 0;
                int[] delays = { 0, 80, 200 };
                for (int attempt = 0; attempt < delays.Length; attempt++)
                {
                    if (delays[attempt] > 0) Thread.Sleep(delays[attempt]);

                    var op = new NativeMethods.SHFILEOPSTRUCTW
                    {
                        hwnd = IntPtr.Zero,
                        wFunc = NativeMethods.FO_DELETE,
                        pFrom = target + "\0\0",
                        pTo = null,
                        fFlags = (ushort)(NativeMethods.FOF_ALLOWUNDO | NativeMethods.FOF_NOCONFIRMATION | NativeMethods.FOF_NOERRORUI | NativeMethods.FOF_SILENT),
                        fAnyOperationsAborted = false,
                        hNameMappings = IntPtr.Zero,
                        lpszProgressTitle = null
                    };

                    int rc = NativeMethods.SHFileOperationW(ref op);
                    if (rc == 0 && !op.fAnyOperationsAborted)
                    {
                        // Verify it's actually gone
                        if (NativeMethods.GetFileAttributesW(extPath) == 0xFFFFFFFF)
                            return;
                    }
                    lastErr = rc;
                    if (!IsTransientDeleteError(rc)) break;
                }

                if (lastErr == 0x78 || lastErr == 0x7C || lastErr == 0x7E || lastErr == 0xB7)
                    throw new IOException("ごみ箱へ移動できませんでした（容量上限超過、またはこのドライブでごみ箱が無効です。「完全に削除」をお試しください / Code: 0x" + lastErr.ToString("X") + "）");
                if (lastErr != 0)
                    throw new IOException("ごみ箱への移動に失敗: " + DescribeWin32Error(lastErr));
                throw new IOException("ごみ箱への移動がキャンセルされたか完了しませんでした（他のアプリが使用中か権限不足の可能性があります）");
            }
            else
            {
                if (isDir)
                    DeleteDirectoryRecursive(target);
                else
                    DeleteSingleFile(extPath, attrs);
            }
        }

        private static void ClearBlockingAttributes(string extPath, uint attrs)
        {
            const uint blocking = NativeMethods.FILE_ATTRIBUTE_READONLY | NativeMethods.FILE_ATTRIBUTE_HIDDEN | NativeMethods.FILE_ATTRIBUTE_SYSTEM;
            if ((attrs & blocking) != 0)
            {
                uint next = attrs & ~blocking;
                if (next == 0) next = NativeMethods.FILE_ATTRIBUTE_NORMAL;
                NativeMethods.SetFileAttributesW(extPath, next);
            }
        }

        private static void DeleteSingleFile(string extPath, uint attrs)
        {
            ClearBlockingAttributes(extPath, attrs);

            int[] delays = { 0, 50, 150, 300 };
            int lastCode = 0;
            for (int attempt = 0; attempt < delays.Length; attempt++)
            {
                if (delays[attempt] > 0) Thread.Sleep(delays[attempt]);
                if (NativeMethods.DeleteFileW(extPath))
                    return;

                lastCode = Marshal.GetLastWin32Error();
                if (lastCode == 2 || lastCode == 3) return; // Already gone
                if (!IsTransientDeleteError(lastCode)) break;
                ClearBlockingAttributes(extPath, NativeMethods.GetFileAttributesW(extPath));
            }

            throw new IOException("ファイル削除失敗: " + DescribeWin32Error(lastCode));
        }

        private static void DeleteDirectoryRecursive(string dirPath)
        {
            string extDir = ToExtendedPath(dirPath);
            uint dirAttrs = NativeMethods.GetFileAttributesW(extDir);
            if (dirAttrs == 0xFFFFFFFF) return;

            if ((dirAttrs & NativeMethods.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                ClearBlockingAttributes(extDir, dirAttrs);
                if (!NativeMethods.RemoveDirectoryW(extDir))
                {
                    int code = Marshal.GetLastWin32Error();
                    if (code != 2 && code != 3)
                        throw new IOException("リンク削除失敗: " + DescribeWin32Error(code));
                }
                return;
            }

            string searchPattern = ToExtendedPath(CombinePath(dirPath, "*"));
            NativeMethods.WIN32_FIND_DATAW findData;
            IntPtr handle = NativeMethods.FindFirstFileExW(
                searchPattern,
                NativeMethods.FINDEX_INFO_LEVELS.FindExInfoBasic,
                out findData,
                NativeMethods.FINDEX_SEARCH_OPS.FindExSearchNameMatch,
                IntPtr.Zero,
                NativeMethods.FIND_FIRST_EX_LARGE_FETCH);

            Exception firstChildError = null;
            if (handle != NativeMethods.INVALID_HANDLE_VALUE)
            {
                try
                {
                    do
                    {
                        string name = findData.cFileName;
                        if (name == "." || name == "..") continue;
                        string child = CombinePath(dirPath, name);
                        uint attrs = findData.dwFileAttributes;

                        try
                        {
                            if ((attrs & NativeMethods.FILE_ATTRIBUTE_DIRECTORY) != 0)
                                DeleteDirectoryRecursive(child);
                            else
                                DeleteSingleFile(ToExtendedPath(child), attrs);
                        }
                        catch (Exception ex)
                        {
                            if (firstChildError == null) firstChildError = ex;
                        }
                    } while (NativeMethods.FindNextFileW(handle, out findData));
                }
                finally
                {
                    NativeMethods.FindClose(handle);
                }
            }

            ClearBlockingAttributes(extDir, dirAttrs);

            int[] delays = { 0, 60, 180, 350 };
            int lastCode = 0;
            for (int attempt = 0; attempt < delays.Length; attempt++)
            {
                if (delays[attempt] > 0) Thread.Sleep(delays[attempt]);
                if (NativeMethods.RemoveDirectoryW(extDir))
                    return;

                lastCode = Marshal.GetLastWin32Error();
                if (lastCode == 2 || lastCode == 3) return; // Already gone
                if (!IsTransientDeleteError(lastCode)) break;
            }

            if (firstChildError != null)
                throw firstChildError;
            throw new IOException("フォルダ削除失敗: " + DescribeWin32Error(lastCode));
        }

        public static string GetExt(string name, bool isDir)
        {
            if (isDir || string.IsNullOrEmpty(name)) return "";
            int idx = name.LastIndexOf('.');
            if (idx <= 0 || idx == name.Length - 1) return "";
            return name.Substring(idx + 1).ToLowerInvariant();
        }

        public static string CombinePath(string dir, string name)
        {
            if (dir.EndsWith("\\", StringComparison.Ordinal))
                return dir + name;
            return dir + "\\" + name;
        }

        public static string ToExtendedPath(string path)
        {
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
                return path;
            if (path.StartsWith(@"\\", StringComparison.Ordinal))
                return @"\\?\UNC\" + path.Substring(2);
            return @"\\?\" + path;
        }

        private static long RawFileTimeToUnixMs(long fileTime)
        {
            if (fileTime <= 0) return 0;
            long ticks = fileTime + 504911232000000000L;
            long diff = ticks - EpochTicks;
            if (diff <= 0) return 0;
            return diff / 10000L;
        }
    }

    // =========================================================================
    // Theme, Formatting & File Category Colors
    // =========================================================================
    internal static class Theme
    {
        public static readonly Color Bg = Color.FromArgb(15, 17, 23);
        public static readonly Color Surface = Color.FromArgb(23, 26, 35);
        public static readonly Color Surface2 = Color.FromArgb(31, 36, 48);
        public static readonly Color Surface3 = Color.FromArgb(40, 46, 61);
        public static readonly Color Border = Color.FromArgb(44, 51, 68);
        public static readonly Color Text = Color.FromArgb(230, 234, 242);
        public static readonly Color TextMuted = Color.FromArgb(147, 157, 180);
        public static readonly Color Accent = Color.FromArgb(79, 140, 255);
        public static readonly Color Danger = Color.FromArgb(229, 83, 83);
        public static readonly Color Warn = Color.FromArgb(229, 169, 60);
        public static readonly Color FolderColor = Color.FromArgb(69, 123, 157);
        public static readonly Color OtherColor = Color.FromArgb(59, 66, 84);

        public sealed class Category
        {
            public string Label;
            public Color Color;
            public string[] Exts;
        }

        public static readonly Category[] Categories = new[]
        {
            new Category { Label = "フォルダ", Color = Color.FromArgb(69, 123, 157), Exts = new string[0] },
            new Category { Label = "動画", Color = Color.FromArgb(224, 90, 109), Exts = new[] { "mp4","mkv","avi","mov","wmv","webm","flv","m4v","ts","m2ts" } },
            new Category { Label = "画像", Color = Color.FromArgb(61, 184, 139), Exts = new[] { "png","jpg","jpeg","webp","gif","bmp","tiff","psd","svg","heic","raw","cr2" } },
            new Category { Label = "圧縮/ISO", Color = Color.FromArgb(224, 159, 62), Exts = new[] { "zip","7z","rar","tar","gz","bz2","xz","iso","img","vhd","vhdx","vmdk" } },
            new Category { Label = "実行/モデル", Color = Color.FromArgb(155, 107, 255), Exts = new[] { "exe","dll","msi","sys","bin","safetensors","ckpt","pt","pth","onnx","gguf","pak","cab" } },
            new Category { Label = "音声", Color = Color.FromArgb(46, 196, 182), Exts = new[] { "mp3","wav","flac","aac","ogg","m4a","wma","opus" } },
            new Category { Label = "文書", Color = Color.FromArgb(78, 168, 222), Exts = new[] { "pdf","doc","docx","xls","xlsx","ppt","pptx","txt","md","csv","rtf","epub" } },
            new Category { Label = "コード", Color = Color.FromArgb(112, 193, 179), Exts = new[] { "js","ts","jsx","tsx","py","cs","cpp","c","h","java","go","rs","html","css","json","xml","yaml","yml","sql","sh","ps1" } },
            new Category { Label = "その他", Color = Color.FromArgb(92, 103, 125), Exts = new string[0] },
        };

        private static readonly Dictionary<string, Color> ExtMap = BuildExtMap();

        private static Dictionary<string, Color> BuildExtMap()
        {
            var m = new Dictionary<string, Color>(StringComparer.OrdinalIgnoreCase);
            foreach (var c in Categories)
                foreach (var ext in c.Exts)
                    m[ext] = c.Color;
            return m;
        }

        public static Color GetColor(string name, bool isDir, bool isOther)
        {
            if (isOther) return OtherColor;
            if (isDir) return FolderColor;
            string ext = ScannerEngine.GetExt(name, false);
            Color c;
            return ExtMap.TryGetValue(ext, out c) ? c : Color.FromArgb(92, 103, 125);
        }

        public static string FormatBytes(long bytes)
        {
            if (bytes <= 0) return "0 B";
            string[] units = { "B", "KB", "MB", "GB", "TB", "PB" };
            int i = Math.Min(units.Length - 1, (int)Math.Floor(Math.Log(bytes) / Math.Log(1024)));
            double val = bytes / Math.Pow(1024, i);
            if (val >= 100) return val.ToString("0") + " " + units[i];
            if (val >= 10) return val.ToString("0.0") + " " + units[i];
            return val.ToString("0.00") + " " + units[i];
        }

        public static string FormatDate(long unixMs)
        {
            if (unixMs <= 0) return "-";
            var dt = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddMilliseconds(unixMs).ToLocalTime();
            return dt.ToString("yyyy/MM/dd HH:mm");
        }
    }

    // =========================================================================
    // Custom GDI+ Squarified Treemap Control
    // =========================================================================
    internal sealed class TreemapItem
    {
        public int NodeId;
        public string Name;
        public long Size;
        public bool IsDir;
        public bool IsOther;
        public int FileCount;
        public List<TreemapItem> Children;
    }

    internal sealed class TreemapHitRect
    {
        public RectangleF Rect;
        public TreemapItem Item;
        public int TopId;
        public string ParentName;
    }

    internal sealed class TreemapControl : Control
    {
        private ScanData _scan;
        private int _rootNodeId;
        private Bitmap _cachedBitmap;
        private readonly List<TreemapHitRect> _hitRects = new List<TreemapHitRect>();
        private TreemapHitRect _hovered;
        private int _highlightedNodeId = -1;
        private readonly ToolTip _toolTip = new ToolTip();
        private string _lastTooltipText = "";

        public event Action<int> NodeDoubleClicked;
        public event Action<int> NodeHovered;
        public event Action<int> NodeClicked;
        public event Action<int, Point> NodeContextMenuRequested;

        public TreemapControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Color.FromArgb(12, 14, 20);
            Cursor = Cursors.Hand;
            _toolTip.InitialDelay = 120;
            _toolTip.ReshowDelay = 80;
            _toolTip.AutoPopDelay = 10000;
        }

        public void SetData(ScanData scan, int nodeId)
        {
            _scan = scan;
            _rootNodeId = nodeId;
            _hovered = null;
            _highlightedNodeId = -1;
            RebuildBitmap();
            Invalidate();
        }

        public void SetHighlight(int nodeId)
        {
            if (_highlightedNodeId == nodeId) return;
            _highlightedNodeId = nodeId;
            Invalidate();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            RebuildBitmap();
            Invalidate();
        }

        private List<TreemapItem> BuildTreemapItems(int nodeId)
        {
            var items = new List<TreemapItem>();
            if (_scan == null || nodeId < 0 || nodeId >= _scan.Nodes.Length) return items;

            long parentSize = _scan.Nodes[nodeId].Size;
            var childIds = _scan.Children[nodeId];
            if (childIds == null || childIds.Count == 0) return items;

            var active = new List<int>(childIds.Count);
            for (int i = 0; i < childIds.Count; i++)
            {
                int cid = childIds[i];
                if (_scan.Deleted[cid] || _scan.Nodes[cid].Size <= 0) continue;
                active.Add(cid);
            }
            active.Sort((a, b) => _scan.Nodes[b].Size.CompareTo(_scan.Nodes[a].Size));

            long otherSize = 0;
            int otherCount = 0;

            for (int i = 0; i < active.Count; i++)
            {
                int cid = active[i];
                var n = _scan.Nodes[cid];
                if (i < 250 && (parentSize == 0 || (double)n.Size / parentSize >= 0.0005 || i < 40))
                {
                    var item = new TreemapItem
                    {
                        NodeId = cid,
                        Name = n.Name,
                        Size = n.Size,
                        IsDir = n.IsDir,
                        FileCount = n.FileCount
                    };

                    if (n.IsDir && parentSize > 0 && (double)n.Size / parentSize >= 0.02)
                    {
                        var subIds = _scan.Children[cid];
                        if (subIds != null && subIds.Count > 0)
                        {
                            var subActive = new List<int>();
                            for (int j = 0; j < subIds.Count; j++)
                            {
                                int sid = subIds[j];
                                if (_scan.Deleted[sid] || _scan.Nodes[sid].Size <= 0) continue;
                                subActive.Add(sid);
                            }
                            subActive.Sort((a, b) => _scan.Nodes[b].Size.CompareTo(_scan.Nodes[a].Size));

                            var subItems = new List<TreemapItem>();
                            long subOtherSize = 0;
                            int subOtherCount = 0;
                            for (int j = 0; j < subActive.Count; j++)
                            {
                                int sid = subActive[j];
                                var sn = _scan.Nodes[sid];
                                if (j < 40 && (double)sn.Size / n.Size >= 0.01)
                                {
                                    subItems.Add(new TreemapItem
                                    {
                                        NodeId = sid,
                                        Name = sn.Name,
                                        Size = sn.Size,
                                        IsDir = sn.IsDir,
                                        FileCount = sn.FileCount
                                    });
                                }
                                else
                                {
                                    subOtherSize += sn.Size;
                                    subOtherCount++;
                                }
                            }
                            if (subOtherCount > 0 && subOtherSize > 0)
                            {
                                subItems.Add(new TreemapItem
                                {
                                    NodeId = -2,
                                    Name = "その他 (" + subOtherCount + "件)",
                                    Size = subOtherSize,
                                    IsOther = true
                                });
                            }
                            if (subItems.Count > 0) item.Children = subItems;
                        }
                    }

                    items.Add(item);
                }
                else
                {
                    otherSize += n.Size;
                    otherCount++;
                }
            }

            if (otherCount > 0 && otherSize > 0)
            {
                items.Add(new TreemapItem
                {
                    NodeId = -2,
                    Name = "その他 (" + otherCount + "件)",
                    Size = otherSize,
                    IsOther = true
                });
            }

            return items;
        }

        private struct LayoutEntry
        {
            public RectangleF Rect;
            public TreemapItem Item;
        }

        private static List<LayoutEntry> Squarify(List<TreemapItem> items, float x, float y, float w, float h)
        {
            var result = new List<LayoutEntry>();
            if (items == null || items.Count == 0 || w <= 1f || h <= 1f) return result;

            double totalSize = 0;
            for (int i = 0; i < items.Count; i++)
                if (items[i].Size > 0) totalSize += items[i].Size;
            if (totalSize <= 0) return result;

            double totalArea = (double)w * h;
            var scaled = new List<KeyValuePair<TreemapItem, double>>(items.Count);
            for (int i = 0; i < items.Count; i++)
                if (items[i].Size > 0)
                    scaled.Add(new KeyValuePair<TreemapItem, double>(items[i], (items[i].Size / totalSize) * totalArea));

            float rx = x, ry = y, rw = w, rh = h;
            int idx = 0;

            while (idx < scaled.Count && rw > 0.5f && rh > 0.5f)
            {
                double shortSide = Math.Min(rw, rh);
                var row = new List<KeyValuePair<TreemapItem, double>> { scaled[idx] };
                double rowSum = scaled[idx].Value;
                idx++;

                while (idx < scaled.Count)
                {
                    double curWorst = WorstRatio(row, rowSum, shortSide);
                    var next = scaled[idx];
                    row.Add(next);
                    double newSum = rowSum + next.Value;
                    double newWorst = WorstRatio(row, newSum, shortSide);
                    if (newWorst <= curWorst)
                    {
                        rowSum = newSum;
                        idx++;
                    }
                    else
                    {
                        row.RemoveAt(row.Count - 1);
                        break;
                    }
                }

                bool horizontal = rw >= rh;
                if (horizontal)
                {
                    float stripW = (float)(rowSum / rh);
                    float cy = ry;
                    for (int i = 0; i < row.Count; i++)
                    {
                        float ch = stripW > 0 ? (float)(row[i].Value / stripW) : 0f;
                        result.Add(new LayoutEntry { Rect = new RectangleF(rx, cy, stripW, ch), Item = row[i].Key });
                        cy += ch;
                    }
                    rx += stripW;
                    rw -= stripW;
                }
                else
                {
                    float stripH = (float)(rowSum / rw);
                    float cx = rx;
                    for (int i = 0; i < row.Count; i++)
                    {
                        float cw = stripH > 0 ? (float)(row[i].Value / stripH) : 0f;
                        result.Add(new LayoutEntry { Rect = new RectangleF(cx, ry, cw, stripH), Item = row[i].Key });
                        cx += cw;
                    }
                    ry += stripH;
                    rh -= stripH;
                }
            }

            return result;
        }

        private static double WorstRatio(List<KeyValuePair<TreemapItem, double>> row, double sum, double side)
        {
            double maxA = 0, minA = double.MaxValue;
            for (int i = 0; i < row.Count; i++)
            {
                double a = row[i].Value;
                if (a > maxA) maxA = a;
                if (a < minA) minA = a;
            }
            if (minA <= 0 || sum <= 0) return double.MaxValue;
            double s2 = side * side;
            double sum2 = sum * sum;
            return Math.Max((s2 * maxA) / sum2, sum2 / (s2 * minA));
        }

        private void RebuildBitmap()
        {
            if (_cachedBitmap != null)
            {
                _cachedBitmap.Dispose();
                _cachedBitmap = null;
            }
            _hitRects.Clear();

            int w = ClientSize.Width;
            int h = ClientSize.Height;
            if (w <= 4 || h <= 4) return;

            var bmp = new Bitmap(w, h);
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.FromArgb(12, 14, 20));
                g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
                g.SmoothingMode = SmoothingMode.None;

                if (_scan == null)
                {
                    using (var f = new Font("Yu Gothic UI", 10f))
                    using (var b = new SolidBrush(Theme.TextMuted))
                    using (var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                    {
                        g.DrawString("スキャンを実行するとここにサイズマップが表示されます", f, b, new RectangleF(0, 0, w, h), sf);
                    }
                    _cachedBitmap = bmp;
                    return;
                }

                var items = BuildTreemapItems(_rootNodeId);
                if (items.Count == 0)
                {
                    using (var f = new Font("Yu Gothic UI", 10f))
                    using (var b = new SolidBrush(Theme.TextMuted))
                    using (var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                    {
                        g.DrawString("表示できるファイルがありません (0 B)", f, b, new RectangleF(0, 0, w, h), sf);
                    }
                    _cachedBitmap = bmp;
                    return;
                }

                string rootName = _scan.Nodes[_rootNodeId].Name;
                var topRects = Squarify(items, 2, 2, w - 4, h - 4);

                using (var headerFont = new Font("Yu Gothic UI", 8.2f, FontStyle.Bold))
                using (var nameFont = new Font("Yu Gothic UI", 8.2f, FontStyle.Bold))
                using (var sizeFont = new Font("Consolas", 7.8f))
                using (var borderPen = new Pen(Color.FromArgb(10, 12, 18), 1f))
                using (var outerPen = new Pen(Color.FromArgb(12, 14, 20), 1.5f))
                using (var headerBrush = new SolidBrush(Color.FromArgb(44, 58, 84)))
                using (var frameBrush = new SolidBrush(Color.FromArgb(30, 37, 52)))
                using (var whiteBrush = new SolidBrush(Color.White))
                using (var subWhiteBrush = new SolidBrush(Color.FromArgb(215, 255, 255, 255)))
                using (var headerTextBrush = new SolidBrush(Color.FromArgb(220, 230, 247)))
                using (var sfClip = new StringFormat { Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
                {
                    foreach (var entry in topRects)
                    {
                        var r = entry.Rect;
                        var it = entry.Item;
                        bool hasNested = it.IsDir && it.Children != null && it.Children.Count > 0 && r.Width > 54 && r.Height > 44;

                        if (hasNested)
                        {
                            float headerH = 19f;
                            var outerRect = new RectangleF(r.X + 1, r.Y + 1, Math.Max(0, r.Width - 2), Math.Max(0, r.Height - 2));
                            g.FillRectangle(frameBrush, outerRect);

                            var hdrRect = new RectangleF(outerRect.X, outerRect.Y, outerRect.Width, headerH);
                            g.FillRectangle(headerBrush, hdrRect);

                            if (outerRect.Width > 50)
                            {
                                var txtRect = new RectangleF(hdrRect.X + 4, hdrRect.Y + 2, hdrRect.Width - 8, headerH - 2);
                                g.DrawString(it.Name + " (" + Theme.FormatBytes(it.Size) + ")", headerFont, headerTextBrush, txtRect, sfClip);
                            }

                            _hitRects.Add(new TreemapHitRect
                            {
                                Rect = hdrRect,
                                Item = it,
                                TopId = it.NodeId,
                                ParentName = rootName
                            });

                            var subRects = Squarify(it.Children, outerRect.X + 2, outerRect.Y + headerH + 2, outerRect.Width - 4, outerRect.Height - headerH - 4);
                            foreach (var sr in subRects)
                            {
                                DrawLeaf(g, sr.Rect, sr.Item, nameFont, sizeFont, whiteBrush, subWhiteBrush, borderPen, sfClip);
                                _hitRects.Add(new TreemapHitRect
                                {
                                    Rect = sr.Rect,
                                    Item = sr.Item,
                                    TopId = it.NodeId,
                                    ParentName = it.Name
                                });
                            }

                            g.DrawRectangle(outerPen, outerRect.X, outerRect.Y, outerRect.Width, outerRect.Height);
                        }
                        else
                        {
                            DrawLeaf(g, r, it, nameFont, sizeFont, whiteBrush, subWhiteBrush, borderPen, sfClip);
                            _hitRects.Add(new TreemapHitRect
                            {
                                Rect = r,
                                Item = it,
                                TopId = it.NodeId,
                                ParentName = rootName
                            });
                        }
                    }
                }
            }

            _cachedBitmap = bmp;
        }

        private static void DrawLeaf(
            Graphics g, RectangleF r, TreemapItem it,
            Font nameFont, Font sizeFont, Brush whiteBrush, Brush subWhiteBrush, Pen borderPen, StringFormat sf)
        {
            float x = r.X + 0.5f;
            float y = r.Y + 0.5f;
            float w = r.Width - 1f;
            float h = r.Height - 1f;
            if (w < 1f || h < 1f) return;

            var rect = new RectangleF(x, y, w, h);
            Color baseCol = Theme.GetColor(it.Name, it.IsDir, it.IsOther);

            if (w > 4f && h > 4f)
            {
                Color topCol = Lighten(baseCol, 18);
                Color botCol = Darken(baseCol, 28);
                using (var lgb = new LinearGradientBrush(rect, topCol, botCol, LinearGradientMode.Vertical))
                {
                    g.FillRectangle(lgb, rect);
                }
            }
            else
            {
                using (var sb = new SolidBrush(baseCol))
                {
                    g.FillRectangle(sb, rect);
                }
            }

            g.DrawRectangle(borderPen, x, y, w, h);

            if (w > 46f && h > 20f)
            {
                g.DrawString(it.Name, nameFont, whiteBrush, new RectangleF(x + 3, y + 3, w - 6, 16), sf);
                if (h > 36f)
                {
                    g.DrawString(Theme.FormatBytes(it.Size), sizeFont, subWhiteBrush, new RectangleF(x + 3, y + 19, w - 6, 15), sf);
                }
            }
        }

        private static Color Lighten(Color c, int amount)
        {
            return Color.FromArgb(Math.Min(255, c.R + amount), Math.Min(255, c.G + amount), Math.Min(255, c.B + amount));
        }

        private static Color Darken(Color c, int amount)
        {
            return Color.FromArgb(Math.Max(0, c.R - amount), Math.Max(0, c.G - amount), Math.Max(0, c.B - amount));
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (_cachedBitmap != null)
            {
                e.Graphics.DrawImageUnscaled(_cachedBitmap, 0, 0);
            }
            else
            {
                e.Graphics.Clear(BackColor);
            }

            if (_highlightedNodeId >= 0)
            {
                using (var pen = new Pen(Color.FromArgb(255, 209, 102), 2.2f))
                {
                    for (int i = 0; i < _hitRects.Count; i++)
                    {
                        var hr = _hitRects[i];
                        if (hr.Item.NodeId == _highlightedNodeId || hr.TopId == _highlightedNodeId)
                        {
                            e.Graphics.DrawRectangle(pen, hr.Rect.X + 1, hr.Rect.Y + 1, Math.Max(0, hr.Rect.Width - 2), Math.Max(0, hr.Rect.Height - 2));
                        }
                    }
                }
            }

            if (_hovered != null)
            {
                using (var pen = new Pen(Color.White, 2f))
                {
                    e.Graphics.DrawRectangle(pen, _hovered.Rect.X + 1, _hovered.Rect.Y + 1, Math.Max(0, _hovered.Rect.Width - 2), Math.Max(0, _hovered.Rect.Height - 2));
                }
            }
        }

        private TreemapHitRect HitTest(Point pt)
        {
            for (int i = _hitRects.Count - 1; i >= 0; i--)
            {
                if (_hitRects[i].Rect.Contains(pt.X, pt.Y))
                    return _hitRects[i];
            }
            return null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            var hit = HitTest(e.Location);
            if (hit != _hovered)
            {
                _hovered = hit;
                Invalidate();
                if (NodeHovered != null) NodeHovered(hit != null ? hit.TopId : -1);

                if (hit != null && _scan != null)
                {
                    long rootSz = _scan.Nodes[_rootNodeId].Size;
                    double pct = rootSz > 0 ? (hit.Item.Size * 100.0 / rootSz) : 0;
                    string tip = hit.Item.Name + "\n" +
                                 Theme.FormatBytes(hit.Item.Size) + " (" + pct.ToString("0.00") + "%)" +
                                 (hit.Item.IsDir ? ("  /  " + hit.Item.FileCount.ToString("N0") + " ファイル") : "") +
                                 "\n場所: " + hit.ParentName;
                    if (tip != _lastTooltipText)
                    {
                        _lastTooltipText = tip;
                        _toolTip.SetToolTip(this, tip);
                    }
                }
                else
                {
                    _lastTooltipText = "";
                    _toolTip.SetToolTip(this, "");
                }
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hovered != null)
            {
                _hovered = null;
                Invalidate();
                if (NodeHovered != null) NodeHovered(-1);
            }
        }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            base.OnMouseClick(e);
            var hit = HitTest(e.Location);
            if (hit == null || hit.Item.IsOther) return;
            if (e.Button == MouseButtons.Left)
            {
                if (NodeClicked != null) NodeClicked(hit.TopId);
            }
            else if (e.Button == MouseButtons.Right)
            {
                if (NodeContextMenuRequested != null) NodeContextMenuRequested(hit.Item.NodeId, PointToScreen(e.Location));
            }
        }

        protected override void OnMouseDoubleClick(MouseEventArgs e)
        {
            base.OnMouseDoubleClick(e);
            if (e.Button != MouseButtons.Left) return;
            var hit = HitTest(e.Location);
            if (hit == null || hit.Item.IsOther) return;
            if (hit.Item.IsDir)
            {
                if (NodeDoubleClicked != null) NodeDoubleClicked(hit.Item.NodeId);
            }
            else if (hit.TopId != hit.Item.NodeId)
            {
                if (NodeDoubleClicked != null) NodeDoubleClicked(hit.TopId);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_cachedBitmap != null) _cachedBitmap.Dispose();
                _toolTip.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    // =========================================================================
    // Dark-Mode Button (readable disabled state)
    // =========================================================================
    internal sealed class DarkButton : Button
    {
        public Color ActiveBg { get; set; }
        public Color ActiveFg { get; set; }

        public DarkButton()
        {
            FlatStyle = FlatStyle.Flat;
            Cursor = Cursors.Hand;
        }

        protected override void OnPaint(PaintEventArgs pevent)
        {
            if (Enabled)
            {
                base.OnPaint(pevent);
                return;
            }
            var g = pevent.Graphics;
            using (var bg = new SolidBrush(Theme.Surface))
                g.FillRectangle(bg, ClientRectangle);
            using (var pen = new Pen(Theme.Border))
                g.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
            TextRenderer.DrawText(g, Text, Font, ClientRectangle, Color.FromArgb(95, 106, 128),
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
        }
    }

    // =========================================================================
    // Double-Buffered ListView Helper
    // =========================================================================
    internal sealed class FastListView : ListView
    {
        public FastListView()
        {
            DoubleBuffered = true;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;
            CheckBoxes = true;
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            BorderStyle = BorderStyle.None;
            OwnerDraw = false;
        }
    }

    // =========================================================================
    // Safe Delete Confirmation Dialog
    // =========================================================================
    internal sealed class DeleteConfirmForm : Form
    {
        public bool UseRecycle { get; private set; }

        public DeleteConfirmForm(List<KeyValuePair<string, long>> targets, bool isUnc, bool preferPermanent)
        {
            Text = "削除の確認";
            Size = new Size(560, 400);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            BackColor = Theme.Surface;
            ForeColor = Theme.Text;
            Font = new Font("Yu Gothic UI", 9.5f);

            long totalBytes = 0;
            foreach (var kv in targets) totalBytes += kv.Value;

            var lblHeader = new Label
            {
                Text = string.Format("以下の {0} 件（合計 {1}）を削除しますか？", targets.Count, Theme.FormatBytes(totalBytes)),
                Font = new Font("Yu Gothic UI", 10.5f, FontStyle.Bold),
                AutoSize = true,
                Location = new Point(16, 14)
            };

            int y = 44;
            if (isUnc)
            {
                var lblWarn = new Label
                {
                    Text = "※ ネットワーク共有 (UNC) の項目はごみ箱を使用できないため、完全に削除されます。",
                    ForeColor = Theme.Warn,
                    AutoSize = true,
                    Location = new Point(16, y)
                };
                Controls.Add(lblWarn);
                y += 26;
            }

            var rbRecycle = new RadioButton
            {
                Text = "ごみ箱へ移動（推奨・復元可能）",
                Location = new Point(18, y),
                AutoSize = true,
                Enabled = !isUnc,
                Checked = !isUnc && !preferPermanent
            };
            y += 26;

            var rbPerm = new RadioButton
            {
                Text = "完全に削除（ごみ箱を経由せず即座に削除・復元不可）",
                ForeColor = Color.FromArgb(255, 130, 130),
                Location = new Point(18, y),
                AutoSize = true,
                Checked = isUnc || preferPermanent
            };
            y += 30;

            var lbTargets = new ListBox
            {
                Location = new Point(16, y),
                Size = new Size(512, 305 - y),
                BackColor = Theme.Bg,
                ForeColor = Theme.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.5f),
                HorizontalScrollbar = true
            };
            foreach (var kv in targets)
                lbTargets.Items.Add(string.Format("[{0,9}]  {1}", Theme.FormatBytes(kv.Value), kv.Key));

            var btnCancel = new Button
            {
                Text = "キャンセル",
                DialogResult = DialogResult.Cancel,
                BackColor = Theme.Surface3,
                ForeColor = Theme.Text,
                FlatStyle = FlatStyle.Flat,
                Location = new Point(320, 318),
                Size = new Size(98, 32)
            };
            btnCancel.FlatAppearance.BorderColor = Theme.Border;

            var btnOk = new Button
            {
                Text = "削除を実行",
                DialogResult = DialogResult.OK,
                BackColor = Theme.Danger,
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Location = new Point(428, 318),
                Size = new Size(100, 32)
            };
            btnOk.FlatAppearance.BorderSize = 0;
            btnOk.Click += (s, e) => { UseRecycle = rbRecycle.Checked && !isUnc; };

            Controls.Add(lblHeader);
            Controls.Add(rbRecycle);
            Controls.Add(rbPerm);
            Controls.Add(lbTargets);
            Controls.Add(btnCancel);
            Controls.Add(btnOk);

            CancelButton = btnCancel;
            AcceptButton = btnOk;
        }
    }

    // =========================================================================
    // Main Desktop Window
    // =========================================================================
    internal sealed class MainForm : Form
    {
        private ScanData _scan;
        private int _currentNodeId = 0;
        private string _sortCol = "size";
        private bool _sortDesc = true;
        private CancellationTokenSource _scanCts;
        private readonly List<int> _currentListIds = new List<int>();
        private readonly List<int> _searchResultIds = new List<int>();

        // Top controls
        private ComboBox _cmbPath;
        private ComboBox _cmbThreads;
        private Button _btnBrowse;
        private Button _btnScan;
        private Button _btnCancel;
        private Button _btnAdmin;
        private FlowLayoutPanel _drivesPanel;

        // Progress & summary
        private Panel _progressPanel;
        private ProgressBar _progressBar;
        private Label _lblProgress;
        private Label _lblCurrentDir;
        private Label _lblSummary;

        // Main workspace
        private SplitContainer _split;
        private int _activeTabIndex = 0;
        private Button _btnTabTree;
        private Button _btnTabSearch;
        private Panel _panelTreeTab;
        private Panel _panelSearchTab;
        private Button _btnUp;
        private TextBox _txtCurrentPath;
        private TextBox _txtFilter;
        private Button _btnDeleteTree;
        private FastListView _lvTree;

        // Search tab
        private TextBox _txtSearchQuery;
        private TextBox _txtSearchExt;
        private ComboBox _cmbMinSize;
        private ComboBox _cmbSearchType;
        private Button _btnSearch;
        private Button _btnDeleteSearch;
        private Label _lblSearchCount;
        private FastListView _lvSearch;

        // Right Treemap
        private Label _lblMapTitle;
        private TreemapControl _treemap;
        private FlowLayoutPanel _legendPanel;

        // Context Menu
        private ContextMenuStrip _ctxMenu;
        private int _ctxNodeId = -1;

        public MainForm()
        {
            Text = "DiskScanner — 超高速ディスク・ファイルサーバー容量マップ" + (ScannerEngine.IsAdministrator() ? " [管理者]" : "");
            Size = new Size(1340, 820);
            MinimumSize = new Size(960, 620);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;
            Font = new Font("Yu Gothic UI", 9.2f);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Application; }
            catch { Icon = SystemIcons.Application; }

            BuildUI();
            LoadDrives();
        }

        private void BuildUI()
        {
            // ---- Top Bar ----
            var topBar = new Panel
            {
                Dock = DockStyle.Top,
                Height = 46,
                BackColor = Theme.Surface,
                Padding = new Padding(10, 8, 10, 8)
            };

            var lblTarget = new Label
            {
                Text = "対象パス:",
                AutoSize = true,
                ForeColor = Theme.TextMuted,
                Location = new Point(10, 14)
            };

            _cmbPath = new ComboBox
            {
                Location = new Point(74, 10),
                Width = 460,
                BackColor = Theme.Bg,
                ForeColor = Theme.Text,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Consolas", 10f),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            _cmbPath.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    StartScan(_cmbPath.Text);
                }
            };

            _btnBrowse = MakeButton("参照...", Theme.Surface2, Theme.Text, 64, 27);
            _btnBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnBrowse.Click += (s, e) =>
            {
                try
                {
                    string selected = ModernFolderPicker.PickFolder(this, "スキャン対象のドライブまたはフォルダを選択", _cmbPath.Text.Trim());
                    if (!string.IsNullOrEmpty(selected))
                    {
                        _cmbPath.Text = selected;
                        StartScan(selected);
                    }
                }
                catch
                {
                    using (var dlg = new FolderBrowserDialog())
                    {
                        dlg.Description = "スキャンするフォルダまたはドライブを選択してください";
                        if (dlg.ShowDialog(this) == DialogResult.OK)
                        {
                            _cmbPath.Text = dlg.SelectedPath;
                            StartScan(dlg.SelectedPath);
                        }
                    }
                }
            };

            _cmbThreads = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList,
                Width = 150,
                BackColor = Theme.Bg,
                ForeColor = Theme.Text,
                FlatStyle = FlatStyle.Flat,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            _cmbThreads.Items.AddRange(new object[] {
                "スレッド: 自動 (SSD/HDD/NAS)",
                "4 スレッド (HDD推奨)",
                "8 スレッド",
                "16 スレッド",
                "32 スレッド",
                "64 スレッド (NAS標準)",
                "96 スレッド (高速NAS)",
                "128 スレッド (VPN/高遅延NAS)"
            });
            _cmbThreads.SelectedIndex = 0;

            _btnScan = MakeButton("スキャン開始", Theme.Accent, Color.White, 108, 27);
            _btnScan.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnScan.Click += (s, e) => StartScan(_cmbPath.Text);

            _btnCancel = MakeButton("中止", Theme.Danger, Color.White, 68, 27);
            _btnCancel.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnCancel.Visible = false;
            _btnCancel.Click += (s, e) => CancelScan();

            _btnAdmin = MakeButton("管理者で再起動", Theme.Surface2, Theme.Warn, 108, 27);
            _btnAdmin.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnAdmin.Visible = !ScannerEngine.IsAdministrator();
            _btnAdmin.Click += (s, e) => RestartAsAdmin();

            topBar.Controls.AddRange(new Control[] { lblTarget, _cmbPath, _btnBrowse, _cmbThreads, _btnScan, _btnCancel, _btnAdmin });
            topBar.Resize += (s, e) =>
            {
                int right = topBar.ClientSize.Width - 10;
                if (_btnAdmin.Visible)
                {
                    _btnAdmin.Location = new Point(right - _btnAdmin.Width, 9);
                    right = _btnAdmin.Left - 6;
                }
                _btnCancel.Location = new Point(right - _btnCancel.Width, 9);
                _btnScan.Location = new Point(_btnCancel.Visible ? (_btnCancel.Left - _btnScan.Width - 6) : (right - _btnScan.Width), 9);
                _cmbThreads.Location = new Point(_btnScan.Left - _cmbThreads.Width - 8, 10);
                _btnBrowse.Location = new Point(_cmbThreads.Left - _btnBrowse.Width - 6, 9);
                _cmbPath.Width = Math.Max(160, _btnBrowse.Left - _cmbPath.Left - 6);
            };

            // ---- Drives Strip ----
            _drivesPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                Height = 56,
                BackColor = Theme.Surface,
                Padding = new Padding(8, 5, 8, 3),
                AutoScroll = true,
                WrapContents = true
            };

            // ---- Progress & Summary Bar ----
            _progressPanel = new Panel
            {
                Dock = DockStyle.Top,
                Height = 48,
                BackColor = Theme.Surface2,
                Padding = new Padding(10, 4, 10, 4)
            };

            _progressBar = new ProgressBar
            {
                Style = ProgressBarStyle.Continuous,
                Minimum = 0,
                Maximum = 1000,
                Value = 0,
                Location = new Point(10, 7),
                Size = new Size(180, 16),
                Visible = false
            };

            _lblProgress = new Label
            {
                Text = "上のドライブをクリックするか、パス（例: C:\\ や \\\\server\\share）を入力して「スキャン開始」を押してください。",
                AutoSize = true,
                ForeColor = Theme.TextMuted,
                Font = new Font("Yu Gothic UI", 9.0f),
                Location = new Point(10, 6)
            };

            _lblCurrentDir = new Label
            {
                Text = "",
                AutoSize = false,
                Height = 18,
                Width = 900,
                AutoEllipsis = true,
                ForeColor = Theme.TextMuted,
                Font = new Font("Consolas", 8.2f),
                Location = new Point(10, 26),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            _lblSummary = new Label
            {
                Text = "",
                AutoSize = true,
                ForeColor = Theme.Text,
                Font = new Font("Consolas", 9.2f),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                Location = new Point(700, 6)
            };

            _progressPanel.Controls.AddRange(new Control[] { _progressBar, _lblProgress, _lblCurrentDir, _lblSummary });
            _progressPanel.Resize += (s, e) =>
            {
                _lblSummary.Left = Math.Max(420, _progressPanel.ClientSize.Width - _lblSummary.Width - 12);
                _lblCurrentDir.Width = Math.Max(200, _progressPanel.ClientSize.Width - 20);
            };

            // ---- Main Split Container ----
            _split = new SplitContainer
            {
                Dock = DockStyle.Fill,
                BackColor = Theme.Border,
                SplitterWidth = 5
            };

            // ---- Left Panel: Custom Dark Tabs ----
            var tabHeader = new Panel { Dock = DockStyle.Top, Height = 32, BackColor = Theme.Surface };
            _btnTabTree = MakeButton("フォルダ一覧", Theme.Accent, Color.White, 118, 26);
            _btnTabTree.Location = new Point(6, 3);
            _btnTabTree.Click += (s, e) => SwitchTab(0);

            _btnTabSearch = MakeButton("全体検索 / 大容量ファイル", Theme.Surface2, Theme.TextMuted, 178, 26);
            _btnTabSearch.Location = new Point(130, 3);
            _btnTabSearch.Click += (s, e) => SwitchTab(1);

            tabHeader.Controls.Add(_btnTabTree);
            tabHeader.Controls.Add(_btnTabSearch);

            var tabBody = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            _panelTreeTab = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg, Visible = true };
            _panelSearchTab = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg, Visible = false };

            // Tree tab toolbar
            var treeTool = new Panel { Dock = DockStyle.Top, Height = 68, BackColor = Theme.Surface, Padding = new Padding(6) };
            _btnUp = MakeButton("↑ 上へ", Theme.Surface2, Theme.Text, 68, 25);
            _btnUp.Location = new Point(6, 6);
            _btnUp.Enabled = false;
            _btnUp.Click += (s, e) =>
            {
                if (_scan != null && _scan.Nodes[_currentNodeId].ParentId >= 0)
                    NavigateTo(_scan.Nodes[_currentNodeId].ParentId);
            };

            _txtCurrentPath = new TextBox
            {
                Location = new Point(80, 7),
                Width = 480,
                ReadOnly = true,
                BackColor = Theme.Bg,
                ForeColor = Theme.Text,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 9.2f),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            var lblFilt = new Label { Text = "絞込:", AutoSize = true, ForeColor = Theme.TextMuted, Location = new Point(8, 41) };
            _txtFilter = new TextBox
            {
                Location = new Point(48, 38),
                Width = 240,
                BackColor = Theme.Bg,
                ForeColor = Theme.Text,
                BorderStyle = BorderStyle.FixedSingle
            };
            _txtFilter.TextChanged += (s, e) => RefreshTreeList();

            _btnDeleteTree = MakeButton("チェック項目を削除", Theme.Danger, Color.White, 136, 25);
            _btnDeleteTree.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnDeleteTree.Click += (s, e) => DeleteCheckedFrom(_lvTree, _currentListIds);

            treeTool.Controls.AddRange(new Control[] { _btnUp, _txtCurrentPath, lblFilt, _txtFilter, _btnDeleteTree });
            treeTool.Resize += (s, e) =>
            {
                _txtCurrentPath.Width = Math.Max(120, treeTool.ClientSize.Width - _txtCurrentPath.Left - 8);
                _btnDeleteTree.Location = new Point(treeTool.ClientSize.Width - _btnDeleteTree.Width - 8, 37);
                _txtFilter.Width = Math.Max(100, _btnDeleteTree.Left - _txtFilter.Left - 10);
            };

            _lvTree = new FastListView { Dock = DockStyle.Fill };
            _lvTree.Columns.Add("名前", 240);
            _lvTree.Columns.Add("サイズ", 92, HorizontalAlignment.Right);
            _lvTree.Columns.Add("割合", 60, HorizontalAlignment.Right);
            _lvTree.Columns.Add("ファイル数", 78, HorizontalAlignment.Right);
            _lvTree.Columns.Add("更新日時", 122, HorizontalAlignment.Right);
            _lvTree.ColumnClick += (s, e) => OnTreeColumnClick(e.Column);
            _lvTree.DoubleClick += (s, e) =>
            {
                if (_lvTree.SelectedIndices.Count == 0) return;
                int id = (int)_lvTree.SelectedItems[0].Tag;
                if (_scan != null && _scan.Nodes[id].IsDir) NavigateTo(id);
            };
            _lvTree.SelectedIndexChanged += (s, e) =>
            {
                if (_lvTree.SelectedItems.Count > 0)
                    _treemap.SetHighlight((int)_lvTree.SelectedItems[0].Tag);
                else
                    _treemap.SetHighlight(-1);
            };
            _lvTree.MouseUp += (s, e) =>
            {
                if (e.Button == MouseButtons.Right && _lvTree.SelectedItems.Count > 0)
                    ShowContextMenu((int)_lvTree.SelectedItems[0].Tag, _lvTree.PointToScreen(e.Location));
            };

            _panelTreeTab.Controls.Add(_lvTree);
            _panelTreeTab.Controls.Add(treeTool);

            // Search tab toolbar
            var searchTool = new Panel { Dock = DockStyle.Top, Height = 70, BackColor = Theme.Surface, Padding = new Padding(6) };
            _txtSearchQuery = new TextBox { Location = new Point(6, 7), Width = 175, BackColor = Theme.Bg, ForeColor = Theme.Text, BorderStyle = BorderStyle.FixedSingle };
            _txtSearchQuery.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; RunSearch(); } };

            var lblExt = new Label { Text = "拡張子:", AutoSize = true, ForeColor = Theme.TextMuted, Location = new Point(188, 10) };
            _txtSearchExt = new TextBox { Location = new Point(236, 7), Width = 72, BackColor = Theme.Bg, ForeColor = Theme.Text, BorderStyle = BorderStyle.FixedSingle };
            _txtSearchExt.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; RunSearch(); } };

            _cmbMinSize = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(316, 6), Width = 108, BackColor = Theme.Bg, ForeColor = Theme.Text, FlatStyle = FlatStyle.Flat };
            _cmbMinSize.Items.AddRange(new object[] { "サイズ: 全て", "10 MB 以上", "100 MB 以上", "500 MB 以上", "1 GB 以上" });
            _cmbMinSize.SelectedIndex = 0;

            _cmbSearchType = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Location = new Point(430, 6), Width = 92, BackColor = Theme.Bg, ForeColor = Theme.Text, FlatStyle = FlatStyle.Flat };
            _cmbSearchType.Items.AddRange(new object[] { "ファイルのみ", "すべて", "フォルダのみ" });
            _cmbSearchType.SelectedIndex = 0;

            _btnSearch = MakeButton("検索", Theme.Accent, Color.White, 64, 25);
            _btnSearch.Location = new Point(528, 6);
            _btnSearch.Click += (s, e) => RunSearch();

            _lblSearchCount = new Label { Text = "空欄のまま検索すると大容量ファイル順に表示されます", AutoSize = true, ForeColor = Theme.TextMuted, Location = new Point(8, 42) };

            _btnDeleteSearch = MakeButton("チェック項目を削除", Theme.Danger, Color.White, 136, 25);
            _btnDeleteSearch.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnDeleteSearch.Click += (s, e) => DeleteCheckedFrom(_lvSearch, _searchResultIds);

            searchTool.Controls.AddRange(new Control[] { _txtSearchQuery, lblExt, _txtSearchExt, _cmbMinSize, _cmbSearchType, _btnSearch, _lblSearchCount, _btnDeleteSearch });
            searchTool.Resize += (s, e) =>
            {
                _btnDeleteSearch.Location = new Point(searchTool.ClientSize.Width - _btnDeleteSearch.Width - 8, 38);
            };

            _lvSearch = new FastListView { Dock = DockStyle.Fill };
            _lvSearch.Columns.Add("名前", 170);
            _lvSearch.Columns.Add("サイズ", 92, HorizontalAlignment.Right);
            _lvSearch.Columns.Add("割合", 58, HorizontalAlignment.Right);
            _lvSearch.Columns.Add("フルパス", 280);
            _lvSearch.DoubleClick += (s, e) =>
            {
                if (_lvSearch.SelectedItems.Count == 0) return;
                int id = (int)_lvSearch.SelectedItems[0].Tag;
                if (_scan != null)
                {
                    int target = _scan.Nodes[id].IsDir ? id : Math.Max(0, _scan.Nodes[id].ParentId);
                    SwitchTab(0);
                    NavigateTo(target);
                }
            };
            _lvSearch.MouseUp += (s, e) =>
            {
                if (e.Button == MouseButtons.Right && _lvSearch.SelectedItems.Count > 0)
                    ShowContextMenu((int)_lvSearch.SelectedItems[0].Tag, _lvSearch.PointToScreen(e.Location));
            };

            _panelSearchTab.Controls.Add(_lvSearch);
            _panelSearchTab.Controls.Add(searchTool);

            tabBody.Controls.Add(_panelTreeTab);
            tabBody.Controls.Add(_panelSearchTab);

            _split.Panel1.BackColor = Theme.Bg;
            _split.Panel1.Controls.Add(tabBody);
            _split.Panel1.Controls.Add(tabHeader);

            // ---- Right Panel: Treemap ----
            var mapHeader = new Panel { Dock = DockStyle.Top, Height = 30, BackColor = Theme.Surface, Padding = new Padding(10, 6, 10, 4) };
            _lblMapTitle = new Label
            {
                Text = "サイズマップ (Treemap)  —  ダブルクリック: ズームイン / 右クリック: メニュー",
                AutoSize = true,
                ForeColor = Theme.Text,
                Font = new Font("Yu Gothic UI", 9f, FontStyle.Bold),
                Location = new Point(10, 6)
            };
            mapHeader.Controls.Add(_lblMapTitle);

            _treemap = new TreemapControl { Dock = DockStyle.Fill };
            _treemap.NodeDoubleClicked += (id) => NavigateTo(id);
            _treemap.NodeClicked += (id) => SelectNodeInTreeList(id);
            _treemap.NodeContextMenuRequested += (id, pt) => ShowContextMenu(id, pt);

            _legendPanel = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom,
                Height = 30,
                BackColor = Theme.Surface2,
                Padding = new Padding(8, 6, 8, 4)
            };
            foreach (var cat in Theme.Categories)
            {
                var swatch = new Panel { Width = 10, Height = 10, BackColor = cat.Color, Margin = new Padding(6, 4, 3, 0) };
                var lbl = new Label { Text = cat.Label, AutoSize = true, ForeColor = Theme.TextMuted, Font = new Font("Yu Gothic UI", 8.2f), Margin = new Padding(0, 1, 6, 0) };
                _legendPanel.Controls.Add(swatch);
                _legendPanel.Controls.Add(lbl);
            }

            _split.Panel2.BackColor = Theme.Surface;
            _split.Panel2.Controls.Add(_treemap);
            _split.Panel2.Controls.Add(mapHeader);
            _split.Panel2.Controls.Add(_legendPanel);

            // ---- Context Menu ----
            _ctxMenu = new ContextMenuStrip();
            _ctxMenu.Items.Add("フォルダを開く (ズームイン)", null, (s, e) =>
            {
                if (_scan != null && _ctxNodeId >= 0 && _scan.Nodes[_ctxNodeId].IsDir)
                {
                    SwitchTab(0);
                    NavigateTo(_ctxNodeId);
                }
            });
            _ctxMenu.Items.Add("エクスプローラーで表示", null, (s, e) => OpenInExplorer(_ctxNodeId));
            _ctxMenu.Items.Add("パスをコピー", null, (s, e) =>
            {
                if (_scan != null && _ctxNodeId >= 0)
                    Clipboard.SetText(_scan.GetFullPath(_ctxNodeId));
            });
            _ctxMenu.Items.Add(new ToolStripSeparator());
            _ctxMenu.Items.Add("ごみ箱へ移動...", null, (s, e) => ConfirmAndDelete(new List<int> { _ctxNodeId }, false));
            _ctxMenu.Items.Add("完全に削除...", null, (s, e) => ConfirmAndDelete(new List<int> { _ctxNodeId }, true));

            // Add top-level controls in Dock order
            Controls.Add(_split);
            Controls.Add(_progressPanel);
            Controls.Add(_drivesPanel);
            Controls.Add(topBar);

            Shown += (s, e) =>
            {
                UpdateDrivesPanelHeight();
                int w = _split.ClientSize.Width;
                if (w > 700)
                {
                    _split.Panel1MinSize = 260;
                    _split.Panel2MinSize = 260;
                    _split.SplitterDistance = (int)(w * 0.48);
                }
            };
            SizeChanged += (s, e) => UpdateDrivesPanelHeight();
        }

        private void UpdateDrivesPanelHeight()
        {
            if (_drivesPanel == null) return;
            int count = _drivesPanel.Controls.Count;
            if (count == 0)
            {
                if (_drivesPanel.Height != 44) _drivesPanel.Height = 44;
                return;
            }
            const int cardStepX = 200; // 192 + 8 margin
            const int rowStepY = 50;   // 44 + 6 margin
            int availW = Math.Max(cardStepX, ClientSize.Width - 16);
            int cols = Math.Max(1, availW / cardStepX);
            int rows = (count + cols - 1) / cols;
            if (rows > 2)
            {
                // Reserve vertical scrollbar width so cards never trigger horizontal scroll
                cols = Math.Max(1, (availW - SystemInformation.VerticalScrollBarWidth - 4) / cardStepX);
                rows = (count + cols - 1) / cols;
            }
            int visibleRows = Math.Min(rows, 2);
            int targetH = visibleRows * rowStepY + 8 + (rows > 2 ? 6 : 0);
            if (_drivesPanel.Height != targetH)
                _drivesPanel.Height = targetH;
        }

        private void SwitchTab(int idx)
        {
            _activeTabIndex = idx;
            _panelTreeTab.Visible = (idx == 0);
            _panelSearchTab.Visible = (idx == 1);

            _btnTabTree.BackColor = idx == 0 ? Theme.Accent : Theme.Surface2;
            _btnTabTree.ForeColor = idx == 0 ? Color.White : Theme.TextMuted;
            _btnTabTree.FlatAppearance.BorderSize = idx == 0 ? 0 : 1;

            _btnTabSearch.BackColor = idx == 1 ? Theme.Accent : Theme.Surface2;
            _btnTabSearch.ForeColor = idx == 1 ? Color.White : Theme.TextMuted;
            _btnTabSearch.FlatAppearance.BorderSize = idx == 1 ? 0 : 1;
        }

        private static Button MakeButton(string text, Color bg, Color fg, int w, int h)
        {
            var b = new DarkButton
            {
                Text = text,
                BackColor = bg,
                ForeColor = fg,
                ActiveBg = bg,
                ActiveFg = fg,
                FlatStyle = FlatStyle.Flat,
                Size = new Size(w, h),
                Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderColor = Theme.Border;
            b.FlatAppearance.BorderSize = bg == Theme.Accent || bg == Theme.Danger ? 0 : 1;
            return b;
        }

        private void LoadDrives()
        {
            _drivesPanel.Controls.Clear();
            string curText = _cmbPath.Text;
            _cmbPath.Items.Clear();

            foreach (var d in DriveInfo.GetDrives())
            {
                if (!d.IsReady) continue;
                string label = "";
                string fmt = "";
                long total = 0, free = 0;
                try { label = d.VolumeLabel ?? ""; } catch { }
                try { fmt = d.DriveFormat ?? ""; } catch { }
                try { total = d.TotalSize; } catch { }
                try { free = d.AvailableFreeSpace; } catch { }
                long used = Math.Max(0, total - free);
                double pct = total > 0 ? (used * 100.0 / total) : 0;

                _cmbPath.Items.Add(d.Name);

                var card = new Panel
                {
                    Size = new Size(192, 44),
                    BackColor = Theme.Surface2,
                    Margin = new Padding(0, 0, 8, 6),
                    Cursor = Cursors.Hand,
                    Tag = d.Name
                };

                string title = string.IsNullOrEmpty(label) ? d.Name : (d.Name + " (" + label + ")");
                string sub = string.Format("使用 {0} / 空き {1}", Theme.FormatBytes(used), Theme.FormatBytes(free));

                card.Paint += (s, pe) =>
                {
                    var g = pe.Graphics;
                    g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
                    using (var pen = new Pen(Theme.Border))
                        g.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1);

                    using (var fTitle = new Font("Yu Gothic UI", 8.5f, FontStyle.Bold))
                    using (var fSub = new Font("Consolas", 7.6f))
                    using (var bText = new SolidBrush(Theme.Text))
                    using (var bMuted = new SolidBrush(Theme.TextMuted))
                    using (var sf = new StringFormat { Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap })
                    {
                        g.DrawString(title, fTitle, bText, new RectangleF(7, 3, card.Width - 46, 16), sf);
                        g.DrawString(fmt, fSub, bMuted, new RectangleF(card.Width - 42, 4, 38, 14));
                        g.DrawString(sub, fSub, bMuted, new RectangleF(7, 27, card.Width - 14, 14), sf);
                    }

                    // Usage bar
                    var barBg = new Rectangle(7, 21, card.Width - 14, 4);
                    using (var bBg = new SolidBrush(Theme.Bg))
                        g.FillRectangle(bBg, barBg);

                    Color barCol = pct >= 90 ? Theme.Danger : pct >= 75 ? Theme.Warn : Theme.Accent;
                    int fillW = (int)(barBg.Width * Math.Min(100.0, pct) / 100.0);
                    using (var bFg = new SolidBrush(barCol))
                        g.FillRectangle(bFg, barBg.X, barBg.Y, fillW, barBg.Height);
                };

                string drvName = d.Name;
                card.Click += (s, e) =>
                {
                    _cmbPath.Text = drvName;
                    StartScan(drvName);
                };
                card.MouseEnter += (s, e) => { card.BackColor = Theme.Surface3; };
                card.MouseLeave += (s, e) => { card.BackColor = Theme.Surface2; };

                _drivesPanel.Controls.Add(card);
            }

            if (!string.IsNullOrEmpty(curText)) _cmbPath.Text = curText;
            else if (_cmbPath.Items.Count > 0) _cmbPath.SelectedIndex = 0;
            UpdateDrivesPanelHeight();
        }

        private int GetRequestedThreads()
        {
            switch (_cmbThreads.SelectedIndex)
            {
                case 1: return 4;
                case 2: return 8;
                case 3: return 16;
                case 4: return 32;
                case 5: return 64;
                case 6: return 96;
                case 7: return 128;
                default: return 0;
            }
        }

        private void StartScan(string path)
        {
            path = (path ?? "").Trim();
            if (string.IsNullOrEmpty(path))
            {
                MessageBox.Show(this, "スキャン対象のドライブまたは UNC パスを指定してください。", "DiskScanner", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            CancelScan();
            _scanCts = new CancellationTokenSource();
            var ct = _scanCts.Token;
            int threads = GetRequestedThreads();

            if (!_cmbPath.Items.Contains(path)) _cmbPath.Items.Insert(0, path);

            _btnScan.Enabled = false;
            _btnCancel.Visible = true;
            _progressBar.Value = 0;
            _progressBar.Visible = true;
            _lblProgress.Location = new Point(198, 6);
            _lblProgress.ForeColor = Color.FromArgb(169, 199, 255);
            _lblProgress.Text = "スキャン準備中: " + path;
            _lblCurrentDir.Text = "走査中: " + path;
            _lblSummary.Text = "";

            var worker = new Thread(() =>
            {
                try
                {
                    var result = ScannerEngine.Scan(path, threads, ct, (p) =>
                    {
                        double sec = Math.Max(0.05, p.ElapsedMs / 1000.0);
                        long speed = (long)(p.ScannedFiles / sec);
                        long remainingDirs = Math.Max(0, p.DiscoveredDirs - p.CompletedDirs);

                        double ratio;
                        string pctPart;
                        string etaPart = "";
                        if (p.EstimatedTotalBytes > 0)
                        {
                            ratio = Math.Min(0.995, (double)p.ScannedBytes / p.EstimatedTotalBytes);
                            pctPart = string.Format("{0:0.0}% ({1} / {2})",
                                ratio * 100.0, Theme.FormatBytes(p.ScannedBytes), Theme.FormatBytes(p.EstimatedTotalBytes));
                            if (ratio >= 0.02 && sec >= 1.0)
                            {
                                double etaSec = sec * (1.0 - ratio) / ratio;
                                etaPart = etaSec >= 60
                                    ? string.Format("  残り約 {0}分{1}秒", (int)(etaSec / 60), (int)(etaSec % 60))
                                    : string.Format("  残り約 {0:0}秒", etaSec);
                            }
                        }
                        else
                        {
                            ratio = p.DiscoveredDirs > 0 ? Math.Min(0.995, (double)p.CompletedDirs / p.DiscoveredDirs) : 0;
                            pctPart = string.Format("{0:0.0}% ({1})", ratio * 100.0, Theme.FormatBytes(p.ScannedBytes));
                        }

                        int barVal = Math.Max(0, Math.Min(1000, (int)(ratio * 1000)));
                        string line1 = string.Format("進捗 {0}  |  フォルダ: {1:N0} / {2:N0} (残 {3:N0})  |  ファイル: {4:N0} 件  |  {5:N0} files/s  |  経過 {6:0.1}s{7}",
                            pctPart, p.CompletedDirs, p.DiscoveredDirs, remainingDirs, p.ScannedFiles, speed, sec, etaPart);
                        string line2 = string.Format("走査中 [{0} / {1}スレッド]: {2}", p.StorageKind, p.Threads, p.CurrentPath);

                        BeginInvoke((Action)(() =>
                        {
                            if (!_btnCancel.Visible) return;
                            _progressBar.Value = barVal;
                            _lblProgress.Text = line1;
                            _lblCurrentDir.Text = line2;
                        }));
                    });

                    BeginInvoke((Action)(() => OnScanCompleted(result)));
                }
                catch (OperationCanceledException)
                {
                    BeginInvoke((Action)(() =>
                    {
                        ResetScanUi();
                        _lblProgress.Text = "スキャンを中止しました。";
                        _lblCurrentDir.Text = "";
                    }));
                }
                catch (Exception ex)
                {
                    BeginInvoke((Action)(() =>
                    {
                        ResetScanUi();
                        _lblProgress.Text = "エラー: " + ex.Message;
                        _lblCurrentDir.Text = "";
                        MessageBox.Show(this, ex.Message, "スキャンエラー", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }));
                }
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void CancelScan()
        {
            if (_scanCts != null)
            {
                try { _scanCts.Cancel(); } catch { }
                _scanCts = null;
            }
        }

        private void ResetScanUi()
        {
            _btnScan.Enabled = true;
            _btnCancel.Visible = false;
            _progressBar.Visible = false;
            _lblProgress.Location = new Point(10, 6);
            _lblProgress.ForeColor = Theme.TextMuted;
        }

        private void OnScanCompleted(ScanData data)
        {
            _scan = data;
            ResetScanUi();
            UpdateSummaryLabel();
            _lblCurrentDir.Text = "対象: " + data.RootPath;
            _txtFilter.Text = "";
            SwitchTab(0);
            NavigateTo(0);
        }

        private void UpdateSummaryLabel()
        {
            if (_scan == null) return;
            double sec = Math.Max(0.01, _scan.ElapsedMs / 1000.0);
            long speed = (long)(_scan.Nodes[0].FileCount / sec);
            _lblProgress.ForeColor = Color.FromArgb(110, 210, 160);
            _lblProgress.Text = string.Format("完了 ({0:0.00}秒 / {1:N0} files/s / {2}スレッド){3}",
                sec, speed, _scan.Threads, _scan.ErrorCount > 0 ? ("  ※アクセス拒否: " + _scan.ErrorCount) : "");
            _lblSummary.Text = string.Format("合計: {0}  |  ファイル: {1:N0}  |  フォルダ: {2:N0}",
                Theme.FormatBytes(_scan.Nodes[0].Size), _scan.Nodes[0].FileCount, _scan.Nodes[0].DirCount + 1);
            _lblSummary.Left = Math.Max(420, _progressPanel.ClientSize.Width - _lblSummary.Width - 12);
        }

        private void NavigateTo(int nodeId)
        {
            if (_scan == null || nodeId < 0 || nodeId >= _scan.Nodes.Length || _scan.Deleted[nodeId]) return;
            _currentNodeId = nodeId;
            _btnUp.Enabled = _scan.Nodes[nodeId].ParentId >= 0;
            string fullPath = _scan.GetFullPath(nodeId);
            _txtCurrentPath.Text = fullPath;
            _lblMapTitle.Text = string.Format("サイズマップ: {0} ({1})", fullPath, Theme.FormatBytes(_scan.Nodes[nodeId].Size));

            RefreshTreeList();
            _treemap.SetData(_scan, nodeId);
        }

        private void OnTreeColumnClick(int colIdx)
        {
            string col = colIdx == 0 ? "name" : colIdx == 1 || colIdx == 2 ? "size" : colIdx == 3 ? "files" : "mtime";
            if (_sortCol == col) _sortDesc = !_sortDesc;
            else { _sortCol = col; _sortDesc = (col != "name"); }
            RefreshTreeList();
        }

        private void RefreshTreeList()
        {
            _lvTree.BeginUpdate();
            _lvTree.Items.Clear();
            _currentListIds.Clear();

            if (_scan != null)
            {
                var childIds = _scan.Children[_currentNodeId];
                long parentSize = _scan.Nodes[_currentNodeId].Size;
                string filter = _txtFilter.Text.Trim().ToLowerInvariant();

                if (childIds != null)
                {
                    for (int i = 0; i < childIds.Count; i++)
                    {
                        int cid = childIds[i];
                        if (_scan.Deleted[cid]) continue;
                        if (filter.Length > 0 && !_scan.Nodes[cid].Name.ToLowerInvariant().Contains(filter))
                            continue;
                        _currentListIds.Add(cid);
                    }
                }

                int dir = _sortDesc ? -1 : 1;
                _currentListIds.Sort((a, b) =>
                {
                    var na = _scan.Nodes[a];
                    var nb = _scan.Nodes[b];
                    if (_sortCol == "name") return string.Compare(na.Name, nb.Name, StringComparison.CurrentCultureIgnoreCase) * dir;
                    if (_sortCol == "files") return na.FileCount.CompareTo(nb.FileCount) * dir;
                    if (_sortCol == "mtime") return na.LastWriteUnixMs.CompareTo(nb.LastWriteUnixMs) * dir;
                    int cmp = na.Size.CompareTo(nb.Size);
                    if (cmp != 0) return cmp * dir;
                    return string.Compare(na.Name, nb.Name, StringComparison.CurrentCultureIgnoreCase);
                });

                int maxShow = Math.Min(1000, _currentListIds.Count);
                for (int i = 0; i < maxShow; i++)
                {
                    int cid = _currentListIds[i];
                    var n = _scan.Nodes[cid];
                    double pct = parentSize > 0 ? (n.Size * 100.0 / parentSize) : 0;
                    string prefix = n.IsDir ? "[DIR] " : "";
                    var lvi = new ListViewItem(prefix + n.Name) { Tag = cid };
                    lvi.SubItems.Add(Theme.FormatBytes(n.Size));
                    lvi.SubItems.Add(pct >= 0.1 ? pct.ToString("0.0") + "%" : pct > 0 ? "<0.1%" : "0%");
                    lvi.SubItems.Add(n.IsDir ? n.FileCount.ToString("N0") : "-");
                    lvi.SubItems.Add(Theme.FormatDate(n.LastWriteUnixMs));
                    if (n.IsDir) lvi.ForeColor = Color.FromArgb(245, 205, 110);
                    _lvTree.Items.Add(lvi);
                }
            }

            _lvTree.EndUpdate();
        }

        private void SelectNodeInTreeList(int nodeId)
        {
            for (int i = 0; i < _lvTree.Items.Count; i++)
            {
                if ((int)_lvTree.Items[i].Tag == nodeId)
                {
                    _lvTree.SelectedIndices.Clear();
                    _lvTree.Items[i].Selected = true;
                    _lvTree.EnsureVisible(i);
                    break;
                }
            }
        }

        private void RunSearch()
        {
            if (_scan == null) return;
            string q = _txtSearchQuery.Text.Trim().ToLowerInvariant();
            string ext = _txtSearchExt.Text.Trim().ToLowerInvariant().TrimStart('.');
            long[] minSizes = { 0, 10L * 1024 * 1024, 100L * 1024 * 1024, 500L * 1024 * 1024, 1024L * 1024 * 1024 };
            long minSz = minSizes[Math.Max(0, _cmbMinSize.SelectedIndex)];
            int typeIdx = _cmbSearchType.SelectedIndex; // 0=file, 1=all, 2=dir

            var matches = new List<int>();
            for (int i = 1; i < _scan.Nodes.Length; i++)
            {
                if (_scan.Deleted[i]) continue;
                var n = _scan.Nodes[i];
                if (typeIdx == 0 && n.IsDir) continue;
                if (typeIdx == 2 && !n.IsDir) continue;
                if (minSz > 0 && n.Size < minSz) continue;
                if (ext.Length > 0 && (n.IsDir || ScannerEngine.GetExt(n.Name, false) != ext)) continue;
                if (q.Length > 0 && !n.Name.ToLowerInvariant().Contains(q)) continue;
                matches.Add(i);
            }

            matches.Sort((a, b) => _scan.Nodes[b].Size.CompareTo(_scan.Nodes[a].Size));
            _searchResultIds.Clear();

            _lvSearch.BeginUpdate();
            _lvSearch.Items.Clear();
            long rootSz = Math.Max(1L, _scan.Nodes[0].Size);
            int maxShow = Math.Min(300, matches.Count);
            for (int i = 0; i < maxShow; i++)
            {
                int id = matches[i];
                _searchResultIds.Add(id);
                var n = _scan.Nodes[id];
                double pct = n.Size * 100.0 / rootSz;
                var lvi = new ListViewItem((n.IsDir ? "[DIR] " : "") + n.Name) { Tag = id };
                lvi.SubItems.Add(Theme.FormatBytes(n.Size));
                lvi.SubItems.Add(pct >= 0.1 ? pct.ToString("0.0") + "%" : "<0.1%");
                lvi.SubItems.Add(_scan.GetFullPath(id));
                if (n.IsDir) lvi.ForeColor = Color.FromArgb(245, 205, 110);
                _lvSearch.Items.Add(lvi);
            }
            _lvSearch.EndUpdate();

            _lblSearchCount.Text = matches.Count > maxShow
                ? string.Format("一致: {0:N0} 件（サイズ上位 {1} 件を表示）", matches.Count, maxShow)
                : string.Format("一致: {0:N0} 件", matches.Count);
        }

        private void ShowContextMenu(int nodeId, Point screenPt)
        {
            if (_scan == null || nodeId <= 0 || nodeId >= _scan.Nodes.Length) return;
            _ctxNodeId = nodeId;
            _ctxMenu.Items[0].Enabled = _scan.Nodes[nodeId].IsDir;
            _ctxMenu.Items[4].Enabled = !_scan.IsUnc;
            _ctxMenu.Show(screenPt);
        }

        private void OpenInExplorer(int nodeId)
        {
            if (_scan == null || nodeId < 0 || nodeId >= _scan.Nodes.Length) return;
            string p = _scan.GetFullPath(nodeId);
            bool isRoot = p.Length <= 3 && p.Length >= 2 && p[1] == ':';
            Process.Start(new ProcessStartInfo("explorer.exe", isRoot ? ("\"" + p + "\"") : ("/select,\"" + p + "\"")) { UseShellExecute = true });
        }

        private void DeleteCheckedFrom(ListView lv, List<int> fallback)
        {
            var ids = new List<int>();
            foreach (ListViewItem item in lv.CheckedItems)
                ids.Add((int)item.Tag);
            if (ids.Count == 0 && lv.SelectedItems.Count > 0)
            {
                foreach (ListViewItem item in lv.SelectedItems)
                    ids.Add((int)item.Tag);
            }
            if (ids.Count == 0)
            {
                MessageBox.Show(this, "削除する項目にチェックを入れるか選択してください。", "DiskScanner", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            ConfirmAndDelete(ids, false);
        }

        private void ConfirmAndDelete(List<int> rawIds, bool preferPermanent)
        {
            if (_scan == null || rawIds.Count == 0) return;

            var valid = new List<int>();
            foreach (int id in rawIds)
                if (id > 0 && id < _scan.Nodes.Length && !_scan.Deleted[id])
                    valid.Add(id);
            if (valid.Count == 0) return;

            var idSet = new HashSet<int>(valid);
            var targets = new List<int>();
            foreach (int id in valid)
            {
                bool hasAnc = false;
                foreach (int other in idSet)
                {
                    if (other != id && _scan.IsAncestor(other, id)) { hasAnc = true; break; }
                }
                if (!hasAnc) targets.Add(id);
            }

            var displayList = new List<KeyValuePair<string, long>>();
            foreach (int id in targets)
                displayList.Add(new KeyValuePair<string, long>(_scan.GetFullPath(id), _scan.Nodes[id].Size));

            bool useRecycle;
            using (var dlg = new DeleteConfirmForm(displayList, _scan.IsUnc, preferPermanent))
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                useRecycle = dlg.UseRecycle;
            }

            UseWaitCursor = true;
            _lblProgress.Text = "削除を実行中...";
            var worker = new Thread(() =>
            {
                int okCount = 0;
                long freed = 0;
                var errors = new List<string>();

                foreach (int id in targets)
                {
                    string p = _scan.GetFullPath(id);
                    long sz = _scan.Nodes[id].Size;
                    try
                    {
                        ScannerEngine.DeleteTarget(p, useRecycle);
                        _scan.MarkSubtreeDeleted(id);
                        okCount++;
                        freed += sz;
                    }
                    catch (Exception ex)
                    {
                        errors.Add(p + ": " + ex.Message);
                    }
                }

                BeginInvoke((Action)(() =>
                {
                    UseWaitCursor = false;
                    UpdateSummaryLabel();
                    NavigateTo(_currentNodeId);
                    if (_activeTabIndex == 1) RunSearch();
                    LoadDrives();

                    if (errors.Count > 0)
                    {
                        MessageBox.Show(this,
                            string.Format("{0} 件削除 ({1} 解放)\n\n失敗 ({2} 件):\n{3}",
                                okCount, Theme.FormatBytes(freed), errors.Count, string.Join("\n", errors.GetRange(0, Math.Min(5, errors.Count)))),
                            "削除結果", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                    else
                    {
                        _lblProgress.Text = string.Format("{0} 件を削除しました ({1} 解放)", okCount, Theme.FormatBytes(freed));
                    }
                }));
            });
            worker.SetApartmentState(ApartmentState.STA);
            worker.IsBackground = true;
            worker.Start();
        }

        private void RestartAsAdmin()
        {
            try
            {
                var psi = new ProcessStartInfo(Application.ExecutablePath)
                {
                    UseShellExecute = true,
                    Verb = "runas"
                };
                Process.Start(psi);
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "管理者としての再起動がキャンセルされました。\n" + ex.Message, "DiskScanner", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }
    }

    // =========================================================================
    // Entry Point
    // =========================================================================
    internal static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--selftest")
            {
                return RunSelfTest();
            }

            try { NativeMethods.SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) =>
            {
                MessageBox.Show("エラーが発生しました:\n" + e.Exception.Message, "DiskScanner エラー", MessageBoxButtons.OK, MessageBoxIcon.Error);
            };
            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            {
                var ex = e.ExceptionObject as Exception;
                MessageBox.Show("致命的なエラーが発生しました:\n" + (ex != null ? ex.Message : Convert.ToString(e.ExceptionObject)), "DiskScanner エラー", MessageBoxButtons.OK, MessageBoxIcon.Error);
            };
            Application.Run(new MainForm());
            return 0;
        }

        private static int RunSelfTest()
        {
            string tmp = Path.Combine(Path.GetTempPath(), "diskscanner_native_test_" + DateTime.UtcNow.Ticks);
            try
            {
                // Verify MainForm constructs cleanly without throwing
                using (var form = new MainForm())
                {
                    if (form.Width <= 0) throw new Exception("Invalid form size");
                }

                Directory.CreateDirectory(Path.Combine(tmp, "sub"));
                File.WriteAllBytes(Path.Combine(tmp, "a.txt"), new byte[1024]);
                string mp4 = Path.Combine(tmp, "sub", "b.mp4");
                File.WriteAllBytes(mp4, new byte[65536]);
                // Set ReadOnly + Hidden + System attributes to verify deletion clears blocking flags
                File.SetAttributes(mp4, FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System);

                var scan = ScannerEngine.Scan(tmp, 8, CancellationToken.None, null);
                if (scan.Nodes[0].Size != 66560 || scan.Nodes[0].FileCount != 2)
                    throw new Exception("Scan mismatch: size=" + scan.Nodes[0].Size + " files=" + scan.Nodes[0].FileCount);

                // Find b.mp4 and delete it
                int mp4Id = -1;
                int subId = -1;
                for (int i = 1; i < scan.Nodes.Length; i++)
                {
                    if (scan.Nodes[i].Name == "b.mp4") mp4Id = i;
                    if (scan.Nodes[i].Name == "sub") subId = i;
                }
                if (mp4Id < 0 || subId < 0) throw new Exception("Nodes not found");

                ScannerEngine.DeleteTarget(scan.GetFullPath(mp4Id), false);
                scan.MarkSubtreeDeleted(mp4Id);

                if (scan.Nodes[0].Size != 1024 || File.Exists(mp4))
                    throw new Exception("File delete verification failed");

                // Verify recursive folder delete
                ScannerEngine.DeleteTarget(scan.GetFullPath(subId), false);
                scan.MarkSubtreeDeleted(subId);
                if (Directory.Exists(Path.Combine(tmp, "sub")))
                    throw new Exception("Folder delete verification failed");

                return 0;
            }
            catch
            {
                return 1;
            }
            finally
            {
                try { Directory.Delete(tmp, true); } catch { }
            }
        }
    }
}
