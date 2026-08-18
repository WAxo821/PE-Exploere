using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PE_Explorer
{
    public class PEValidator
    {
        private readonly byte[] _data;

        public PEValidator(byte[] data)
        {
            _data = data;
        }

        public bool DOSCheck()
        {
            if (_data.Length < 2)
                return false;

            return _data[0] == 0x4D && _data[1] == 0x5A;
        }

        public bool NTcheck()
        {
            if (_data.Length < 0x40)
                return false;

            uint lfaNew = BitConverter.ToUInt32(_data, 0x3C);

            if (lfaNew + 4 > _data.Length)
                return false;

            uint signature = BitConverter.ToUInt32(_data, (int)lfaNew);

            return signature == 0x00004550;
        }
    }

    public class FileHeaderData
    {
        public ushort Machine { get; set; }
        public ushort NumberOfSections { get; set; }
        public uint TimeDateStamp { get; set; }
        public uint PointerToSymbolTable { get; set; }
        public uint NumberOfSymbols { get; set; }
        public ushort SizeOfOptionalHeader { get; set; }
        public ushort Characteristics { get; set; }
    }

    public class OptionalHeaderData
    {
        public ushort Magic { get; set; }
        public byte MajorLinkerVersion { get; set; }
        public byte MinorLinkerVersion { get; set; }
        public uint SizeOfCode { get; set; }
        public uint SizeOfInitializedData { get; set; }
        public uint SizeOfUninitializedData { get; set; }
        public uint AddressOfEntryPoint { get; set; }
        public uint BaseOfCode { get; set; }
        public uint? BaseOfData { get; set; }
        public ulong ImageBase { get; set; }
        public uint SectionAlignment { get; set; }
        public uint FileAlignment { get; set; }
        public ushort MajorOperatingSystemVersion { get; set; }
        public ushort MinorOperatingSystemVersion { get; set; }
        public ushort MajorImageVersion { get; set; }
        public ushort MinorImageVersion { get; set; }
        public ushort MajorSubsystemVersion { get; set; }
        public ushort MinorSubsystemVersion { get; set; }
        public uint Win32VersionValue { get; set; }
        public uint SizeOfImage { get; set; }
        public uint SizeOfHeaders { get; set; }
        public uint CheckSum { get; set; }
        public ushort Subsystem { get; set; }
        public ushort DllCharacteristics { get; set; }
        public ulong SizeOfStackReserve { get; set; }
        public ulong SizeOfStackCommit { get; set; }
        public ulong SizeOfHeapReserve { get; set; }
        public ulong SizeOfHeapCommit { get; set; }
        public uint LoaderFlags { get; set; }
        public uint NumberOfRvaAndSizes { get; set; }
        public List<DataDirectoryEntry> DataDirectories { get; set; }
    }

    public class DataDirectoryEntry
    {
        public uint VirtualAddress { get; set; }
        public uint Size { get; set; }
    }

    public class SectionHeaderData
    {
        public string Name { get; set; }
        public uint VirtualSize { get; set; }
        public uint VirtualAddress { get; set; }
        public uint SizeOfRawData { get; set; }
        public uint PointerToRawData { get; set; }
        public uint PointerToRelocations { get; set; }
        public uint PointerToLinenumbers { get; set; }
        public ushort NumberOfRelocations { get; set; }
        public ushort NumberOfLinenumbers { get; set; }
        public uint Characteristics { get; set; }
    }

    public class ImportData
    {
        public string DllName { get; set; }
        public List<string> FunctionNames { get; set; } = new List<string>();
    }

    public class ExportedFunctionData
    {
        public string Name { get; set; }
        public uint Ordinal { get; set; }
        public uint Address { get; set; }
        public string ForwarderName { get; set; }
    }

    public class ExportData
    {
        public string DllName { get; set; }
        public uint OrdinalBase { get; set; }
        public List<ExportedFunctionData> Functions { get; set; } = new List<ExportedFunctionData>();
    }

    public class ResourceDirectoryData
    {
        public string Name { get; set; }
        public uint Id { get; set; }
        public bool IsId { get; set; }
        public List<ResourceDirectoryData> SubDirectories { get; set; } = new List<ResourceDirectoryData>();
        public List<ResourceEntryData> DataEntries { get; set; } = new List<ResourceEntryData>();
    }

    public class ResourceEntryData
    {
        public string Name { get; set; }
        public uint Id { get; set; }
        public bool IsId { get; set; }
        public uint OffsetToData { get; set; }
        public uint Size { get; set; }
        public uint CodePage { get; set; }
    }

    public class RelocationEntryData
    {
        public ushort Type { get; set; }
        public uint Rva { get; set; }
    }

    public class RelocationBlockData
    {
        public uint PageRva { get; set; }
        public List<RelocationEntryData> Entries { get; set; } = new List<RelocationEntryData>();
    }

    public class RelocationData
    {
        public List<RelocationBlockData> Blocks { get; set; } = new List<RelocationBlockData>();
    }

    public class TlsData
    {
        public ulong StartAddressOfRawData { get; set; }
        public ulong EndAddressOfRawData { get; set; }
        public ulong AddressOfIndex { get; set; }
        public ulong AddressOfCallbacks { get; set; }
        public uint SizeOfZeroFill { get; set; }
        public uint Characteristics { get; set; }
        public List<ulong> CallbackAddresses { get; set; } = new List<ulong>();
    }

    public class DebugEntryData
    {
        public uint Type { get; set; }
        public uint TimeDateStamp { get; set; }
        public uint SizeOfData { get; set; }
        public uint AddressOfRawData { get; set; }
        public uint PointerToRawData { get; set; }
        public string Signature { get; set; }
        public string PdbPath { get; set; }
    }

    public class DebugData
    {
        public List<DebugEntryData> Entries { get; set; } = new List<DebugEntryData>();
    }

    public class CertificateEntryData
    {
        public uint Length { get; set; }
        public ushort Revision { get; set; }
        public ushort CertificateType { get; set; }
    }

    public class CertificateData
    {
        public List<CertificateEntryData> Entries { get; set; } = new List<CertificateEntryData>();
    }

    public class DelayImportData
    {
        public uint Attributes { get; set; }
        public uint Timestamp { get; set; }
        public string DllName { get; set; }
        public List<string> FunctionNames { get; set; } = new List<string>();
    }

    public class PEParser
    {
        private readonly byte[] _data;

        public PEParser(byte[] data)
        {
            _data = data;
        }

        public FileHeaderData ParseFileHeader()
        {
            uint lfaNew = BitConverter.ToUInt32(_data, 0x3C);
            uint fileHeaderOffset = lfaNew + 4;

            if (fileHeaderOffset + 20 > _data.Length)
            {
                Console.WriteLine("超出文件范围");
                return null;
            }

            return new FileHeaderData
            {
                Machine = BitConverter.ToUInt16(_data, (int)fileHeaderOffset + 0),
                NumberOfSections = BitConverter.ToUInt16(_data, (int)fileHeaderOffset + 2),
                TimeDateStamp = BitConverter.ToUInt32(_data, (int)fileHeaderOffset + 4),
                PointerToSymbolTable = BitConverter.ToUInt32(_data, (int)fileHeaderOffset + 8),
                NumberOfSymbols = BitConverter.ToUInt32(_data, (int)fileHeaderOffset + 12),
                SizeOfOptionalHeader = BitConverter.ToUInt16(_data, (int)fileHeaderOffset + 16),
                Characteristics = BitConverter.ToUInt16(_data, (int)fileHeaderOffset + 18)
            };
        }

        public OptionalHeaderData ParseOptionalHeader()
        {
            uint lfaNew = BitConverter.ToUInt32(_data, 0x3C);
            uint optOffset = lfaNew + 4 + 20;

            if (optOffset + 2 > _data.Length)
            {
                Console.WriteLine("可选头超出文件范围");
                return null;
            }

            ushort magic = BitConverter.ToUInt16(_data, (int)optOffset);

            if (magic != 0x10B && magic != 0x20B)
            {
                Console.WriteLine($"无效的 Optional Header Magic: 0x{magic:X4}");
                return null;
            }

            var header = new OptionalHeaderData { Magic = magic };

            header.MajorLinkerVersion = _data[(int)optOffset + 2];
            header.MinorLinkerVersion = _data[(int)optOffset + 3];
            header.SizeOfCode = BitConverter.ToUInt32(_data, (int)optOffset + 4);
            header.SizeOfInitializedData = BitConverter.ToUInt32(_data, (int)optOffset + 8);
            header.SizeOfUninitializedData = BitConverter.ToUInt32(_data, (int)optOffset + 12);
            header.AddressOfEntryPoint = BitConverter.ToUInt32(_data, (int)optOffset + 16);
            header.BaseOfCode = BitConverter.ToUInt32(_data, (int)optOffset + 20);

            if (magic == 0x10B)
            {
                header.BaseOfData = BitConverter.ToUInt32(_data, (int)optOffset + 24);
                header.ImageBase = BitConverter.ToUInt32(_data, (int)optOffset + 28);
                header.SectionAlignment = BitConverter.ToUInt32(_data, (int)optOffset + 32);
                header.FileAlignment = BitConverter.ToUInt32(_data, (int)optOffset + 36);
                header.MajorOperatingSystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 40);
                header.MinorOperatingSystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 42);
                header.MajorImageVersion = BitConverter.ToUInt16(_data, (int)optOffset + 44);
                header.MinorImageVersion = BitConverter.ToUInt16(_data, (int)optOffset + 46);
                header.MajorSubsystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 48);
                header.MinorSubsystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 50);
                header.Win32VersionValue = BitConverter.ToUInt32(_data, (int)optOffset + 52);
                header.SizeOfImage = BitConverter.ToUInt32(_data, (int)optOffset + 56);
                header.SizeOfHeaders = BitConverter.ToUInt32(_data, (int)optOffset + 60);
                header.CheckSum = BitConverter.ToUInt32(_data, (int)optOffset + 64);
                header.Subsystem = BitConverter.ToUInt16(_data, (int)optOffset + 68);
                header.DllCharacteristics = BitConverter.ToUInt16(_data, (int)optOffset + 70);
                header.SizeOfStackReserve = BitConverter.ToUInt32(_data, (int)optOffset + 72);
                header.SizeOfStackCommit = BitConverter.ToUInt32(_data, (int)optOffset + 76);
                header.SizeOfHeapReserve = BitConverter.ToUInt32(_data, (int)optOffset + 80);
                header.SizeOfHeapCommit = BitConverter.ToUInt32(_data, (int)optOffset + 84);
                header.LoaderFlags = BitConverter.ToUInt32(_data, (int)optOffset + 88);
                header.NumberOfRvaAndSizes = BitConverter.ToUInt32(_data, (int)optOffset + 92);
            }
            else if (magic == 0x20B)
            {
                header.BaseOfData = null;
                header.ImageBase = BitConverter.ToUInt64(_data, (int)optOffset + 24);
                header.SectionAlignment = BitConverter.ToUInt32(_data, (int)optOffset + 32);
                header.FileAlignment = BitConverter.ToUInt32(_data, (int)optOffset + 36);
                header.MajorOperatingSystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 40);
                header.MinorOperatingSystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 42);
                header.MajorImageVersion = BitConverter.ToUInt16(_data, (int)optOffset + 44);
                header.MinorImageVersion = BitConverter.ToUInt16(_data, (int)optOffset + 46);
                header.MajorSubsystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 48);
                header.MinorSubsystemVersion = BitConverter.ToUInt16(_data, (int)optOffset + 50);
                header.Win32VersionValue = BitConverter.ToUInt32(_data, (int)optOffset + 52);
                header.SizeOfImage = BitConverter.ToUInt32(_data, (int)optOffset + 56);
                header.SizeOfHeaders = BitConverter.ToUInt32(_data, (int)optOffset + 60);
                header.CheckSum = BitConverter.ToUInt32(_data, (int)optOffset + 64);
                header.Subsystem = BitConverter.ToUInt16(_data, (int)optOffset + 68);
                header.DllCharacteristics = BitConverter.ToUInt16(_data, (int)optOffset + 70);
                header.SizeOfStackReserve = BitConverter.ToUInt64(_data, (int)optOffset + 72);
                header.SizeOfStackCommit = BitConverter.ToUInt64(_data, (int)optOffset + 80);
                header.SizeOfHeapReserve = BitConverter.ToUInt64(_data, (int)optOffset + 88);
                header.SizeOfHeapCommit = BitConverter.ToUInt64(_data, (int)optOffset + 96);
                header.LoaderFlags = BitConverter.ToUInt32(_data, (int)optOffset + 104);
                header.NumberOfRvaAndSizes = BitConverter.ToUInt32(_data, (int)optOffset + 108);
            }

            // PE32+ 的可选头比 PE32 长：ImageBase 占 8 字节且没有 BaseOfData，数据目录要多跳 16 字节
            uint dataDirOffset = optOffset + 96;

            if (magic == 0x20B)
                dataDirOffset = optOffset + 112;

            uint count = header.NumberOfRvaAndSizes;

            if (count > 16)
                count = 16;

            header.DataDirectories = new List<DataDirectoryEntry>();

            for (int i = 0; i < count; i++)
            {
                uint entryOffset = dataDirOffset + (uint)(i * 8);

                if (entryOffset + 8 > _data.Length)
                    break;

                header.DataDirectories.Add(new DataDirectoryEntry
                {
                    VirtualAddress = BitConverter.ToUInt32(_data, (int)entryOffset),
                    Size = BitConverter.ToUInt32(_data, (int)entryOffset + 4)
                });
            }

            return header;
        }

        public List<SectionHeaderData> ParseSectionHeaders(ushort numberOfSections, ushort sizeOfOptionalHeader)
        {
            uint lfaNew = BitConverter.ToUInt32(_data, 0x3C);
            uint sectionTableOffset = lfaNew + 4 + 20 + sizeOfOptionalHeader;

            var sections = new List<SectionHeaderData>();

            for (int i = 0; i < numberOfSections; i++)
            {
                uint offset = sectionTableOffset + (uint)(i * 40);

                if (offset + 40 > _data.Length)
                {
                    Console.WriteLine($"节区 {i} 超出文件范围");
                    break;
                }

                string name = Encoding.ASCII.GetString(_data, (int)offset, 8)
                                      .TrimEnd('\0');

                sections.Add(new SectionHeaderData
                {
                    Name = name,
                    VirtualSize = BitConverter.ToUInt32(_data, (int)offset + 8),
                    VirtualAddress = BitConverter.ToUInt32(_data, (int)offset + 12),
                    SizeOfRawData = BitConverter.ToUInt32(_data, (int)offset + 16),
                    PointerToRawData = BitConverter.ToUInt32(_data, (int)offset + 20),
                    PointerToRelocations = BitConverter.ToUInt32(_data, (int)offset + 24),
                    PointerToLinenumbers = BitConverter.ToUInt32(_data, (int)offset + 28),
                    NumberOfRelocations = BitConverter.ToUInt16(_data, (int)offset + 32),
                    NumberOfLinenumbers = BitConverter.ToUInt16(_data, (int)offset + 34),
                    Characteristics = BitConverter.ToUInt32(_data, (int)offset + 36)
                });
            }

            return sections;
        }

        public uint RvaToFileOffSet(uint rva, List<SectionHeaderData> sections)
        {
            foreach (var section in sections)
            {
                if (rva >= section.VirtualAddress &&
                    rva < section.VirtualAddress + section.VirtualSize)
                {
                    return rva - section.VirtualAddress + section.PointerToRawData;
                }
            }

            return 0;
        }

        public List<ImportData> ParseImports(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            var imports = new List<ImportData>();

            if (header.DataDirectories.Count < 2)
                return imports;

            DataDirectoryEntry importDir = header.DataDirectories[1];

            if (importDir.VirtualAddress == 0)
                return imports;

            uint descriptorRva = importDir.VirtualAddress;

            while (true)
            {
                uint descriptorOffset = RvaToFileOffSet(descriptorRva, sections);

                if (descriptorOffset == 0 || descriptorOffset + 20 > _data.Length)
                    break;

                bool allZero = true;

                for (int i = 0; i < 20; i++)
                {
                    if (_data[(int)descriptorOffset + i] != 0)
                    {
                        allZero = false;
                        break;
                    }
                }

                if (allZero)
                    break;

                uint originalFirstThunk = BitConverter.ToUInt32(_data, (int)descriptorOffset + 0);
                // +4 TimeDateStamp 和 +8 ForwarderChain 用不上，跳过
                uint nameRva = BitConverter.ToUInt32(_data, (int)descriptorOffset + 12);
                uint firstThunk = BitConverter.ToUInt32(_data, (int)descriptorOffset + 16);

                var import = new ImportData();

                string dllName = ReadAsciiString(nameRva, sections);

                if (dllName == null)
                    break;

                import.DllName = dllName;

                // INT 优先，文件没写 INT 时退回 IAT
                uint thunkRva = originalFirstThunk;

                if (thunkRva == 0)
                    thunkRva = firstThunk;

                if (thunkRva == 0)
                    break;

                import.FunctionNames = ReadThunkNames(thunkRva, header.Magic, sections);

                imports.Add(import);
                descriptorRva += 20;
            }

            return imports;
        }

        public ExportData ParseExports(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            if (header.DataDirectories.Count < 1)
                return null;

            DataDirectoryEntry exportDir = header.DataDirectories[0];

            if (exportDir.VirtualAddress == 0)
                return null;

            uint exportOffset = RvaToFileOffSet(exportDir.VirtualAddress, sections);

            if (exportOffset == 0 || exportOffset + 40 > _data.Length)
                return null;

            // +0 Characteristics、+4 TimeDateStamp、+8/+10 版本号 用不上，跳过
            uint nameRva = BitConverter.ToUInt32(_data, (int)exportOffset + 12);
            uint ordinalBase = BitConverter.ToUInt32(_data, (int)exportOffset + 16);
            uint numberOfFunctions = BitConverter.ToUInt32(_data, (int)exportOffset + 20);
            uint numberOfNames = BitConverter.ToUInt32(_data, (int)exportOffset + 24);
            uint eatRva = BitConverter.ToUInt32(_data, (int)exportOffset + 28);
            uint entRva = BitConverter.ToUInt32(_data, (int)exportOffset + 32);
            uint eotRva = BitConverter.ToUInt32(_data, (int)exportOffset + 36);

            // 防止损坏文件声明超大数量，后面按这个数量申请数组会内存爆炸
            if (numberOfFunctions > 0x10000)
                return null;

            if (numberOfNames > numberOfFunctions)
            {
                numberOfNames = numberOfFunctions;
            }

            var export = new ExportData();

            export.DllName = ReadAsciiString(nameRva, sections);

            if (export.DllName == null)
                return null;

            export.OrdinalBase = ordinalBase;

            // EAT：全部函数的 RVA
            uint eatOffset = RvaToFileOffSet(eatRva, sections);

            if (eatOffset == 0 || (int)eatOffset + (int)numberOfFunctions * 4 > _data.Length)
                return null;

            uint[] eat = new uint[(int)numberOfFunctions];

            for (int i = 0; i < (int)numberOfFunctions; i++)
            {
                eat[i] = BitConverter.ToUInt32(_data, (int)eatOffset + i * 4);
            }

            // ENT + EOT：名字字符串和对应的 EAT 下标
            uint entOffset = RvaToFileOffSet(entRva, sections);
            uint eotOffset = RvaToFileOffSet(eotRva, sections);

            if (entOffset == 0 || eotOffset == 0 ||
                (int)entOffset + (int)numberOfNames * 4 > _data.Length ||
                (int)eotOffset + (int)numberOfNames * 2 > _data.Length)
            {
                return null;
            }

            string[] names = new string[(int)numberOfFunctions];

            for (int j = 0; j < (int)numberOfNames; j++)
            {
                uint funcNameRva = BitConverter.ToUInt32(_data, (int)entOffset + j * 4);
                ushort eatIndex = BitConverter.ToUInt16(_data, (int)eotOffset + j * 2);

                if (eatIndex >= numberOfFunctions)
                    continue;

                names[eatIndex] = ReadAsciiString(funcNameRva, sections);
            }

            // 组装：EAT 每个下标对应一个导出函数
            for (int i = 0; i < (int)numberOfFunctions; i++)
            {
                var func = new ExportedFunctionData();

                func.Ordinal = ordinalBase + (uint)i;
                func.Address = eat[i];
                func.Name = names[i];

                // 地址落在导出表范围内 = 转发函数，指向 "目标DLL.函数名" 字符串
                if (eat[i] >= exportDir.VirtualAddress && eat[i] < exportDir.VirtualAddress + exportDir.Size)
                {
                    func.ForwarderName = ReadAsciiString(eat[i], sections);
                }

                export.Functions.Add(func);
            }

            return export;
        }

        public ResourceDirectoryData ParseResources(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            if (header.DataDirectories.Count < 3)
                return null;

            DataDirectoryEntry resourceDir = header.DataDirectories[2];

            if (resourceDir.VirtualAddress == 0)
                return null;

            uint baseOffset = RvaToFileOffSet(resourceDir.VirtualAddress, sections);

            if (baseOffset == 0)
                return null;

            return ParseResourceDirectory(baseOffset, baseOffset, 0);
        }

        public RelocationData ParseRelocations(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            if (header.DataDirectories.Count < 6)
                return null;

            DataDirectoryEntry relocDir = header.DataDirectories[5];

            if (relocDir.VirtualAddress == 0)
                return null;

            uint relocOffset = RvaToFileOffSet(relocDir.VirtualAddress, sections);

            if (relocOffset == 0)
                return null;

            // 用数据目录的 Size 当边界，比找空块结尾更可靠
            uint endOffset = relocOffset + relocDir.Size;

            if (endOffset > _data.Length)
                endOffset = (uint)_data.Length;

            var relocations = new RelocationData();

            uint currentOffset = relocOffset;

            while (currentOffset + 8 <= endOffset)
            {
                uint pageRva = BitConverter.ToUInt32(_data, (int)currentOffset + 0);
                uint sizeOfBlock = BitConverter.ToUInt32(_data, (int)currentOffset + 4);

                if (sizeOfBlock < 8)
                    break;

                if (currentOffset + sizeOfBlock > endOffset)
                    break;

                var block = new RelocationBlockData();
                block.PageRva = pageRva;

                uint entriesCount = (sizeOfBlock - 8) / 2;

                for (int i = 0; i < (int)entriesCount; i++)
                {
                    ushort word = BitConverter.ToUInt16(_data, (int)currentOffset + 8 + i * 2);

                    // 高 4 位是类型，低 12 位是页内偏移
                    ushort type = (ushort)(word >> 12);
                    ushort offsetInPage = (ushort)(word & 0x0FFF);

                    var entry = new RelocationEntryData();
                    entry.Type = type;
                    entry.Rva = pageRva + offsetInPage;

                    block.Entries.Add(entry);
                }

                relocations.Blocks.Add(block);
                currentOffset += sizeOfBlock;
            }

            return relocations;
        }

        public TlsData ParseTls(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            if (header.DataDirectories.Count < 10)
                return null;

            DataDirectoryEntry tlsDir = header.DataDirectories[9];

            if (tlsDir.VirtualAddress == 0)
                return null;

            uint tlsOffset = RvaToFileOffSet(tlsDir.VirtualAddress, sections);

            if (tlsOffset == 0)
                return null;

            bool is64 = header.Magic == 0x20B;
            int structSize = is64 ? 40 : 24;

            if (tlsOffset + structSize > _data.Length)
                return null;

            var tls = new TlsData();

            if (is64)
            {
                tls.StartAddressOfRawData = BitConverter.ToUInt64(_data, (int)tlsOffset + 0);
                tls.EndAddressOfRawData = BitConverter.ToUInt64(_data, (int)tlsOffset + 8);
                tls.AddressOfIndex = BitConverter.ToUInt64(_data, (int)tlsOffset + 16);
                tls.AddressOfCallbacks = BitConverter.ToUInt64(_data, (int)tlsOffset + 24);
                tls.SizeOfZeroFill = BitConverter.ToUInt32(_data, (int)tlsOffset + 32);
                tls.Characteristics = BitConverter.ToUInt32(_data, (int)tlsOffset + 36);
            }
            else
            {
                tls.StartAddressOfRawData = BitConverter.ToUInt32(_data, (int)tlsOffset + 0);
                tls.EndAddressOfRawData = BitConverter.ToUInt32(_data, (int)tlsOffset + 4);
                tls.AddressOfIndex = BitConverter.ToUInt32(_data, (int)tlsOffset + 8);
                tls.AddressOfCallbacks = BitConverter.ToUInt32(_data, (int)tlsOffset + 12);
                tls.SizeOfZeroFill = BitConverter.ToUInt32(_data, (int)tlsOffset + 16);
                tls.Characteristics = BitConverter.ToUInt32(_data, (int)tlsOffset + 20);
            }

            // 回调数组：VA 数组，0 结尾。结构里全是 VA，转文件偏移前先减 ImageBase
            if (tls.AddressOfCallbacks != 0)
            {
                ulong callbackRva = tls.AddressOfCallbacks - header.ImageBase;
                uint callbackOffset = RvaToFileOffSet((uint)callbackRva, sections);

                if (callbackOffset != 0)
                {
                    int callbackSize = is64 ? 8 : 4;
                    int index = 0;

                    while (true)
                    {
                        uint currentOffset = callbackOffset + (uint)(index * callbackSize);

                        if (currentOffset + callbackSize > _data.Length)
                            break;

                        ulong callbackVa;

                        if (callbackSize == 8)
                            callbackVa = BitConverter.ToUInt64(_data, (int)currentOffset);
                        else
                            callbackVa = BitConverter.ToUInt32(_data, (int)currentOffset);

                        if (callbackVa == 0)
                            break;

                        tls.CallbackAddresses.Add(callbackVa);
                        index++;
                    }
                }
            }

            return tls;
        }

        public DebugData ParseDebug(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            if (header.DataDirectories.Count < 7)
                return null;

            DataDirectoryEntry debugDir = header.DataDirectories[6];

            if (debugDir.VirtualAddress == 0)
                return null;

            uint debugOffset = RvaToFileOffSet(debugDir.VirtualAddress, sections);

            if (debugOffset == 0)
                return null;

            uint endOffset = debugOffset + debugDir.Size;

            if (endOffset > _data.Length)
                endOffset = (uint)_data.Length;

            int entryCount = (int)((endOffset - debugOffset) / 28);

            var debug = new DebugData();

            for (int i = 0; i < entryCount; i++)
            {
                uint entryOffset = debugOffset + (uint)(i * 28);

                var entry = new DebugEntryData();

                // +0 Characteristics、+8/+10 版本号 用不上，跳过
                entry.TimeDateStamp = BitConverter.ToUInt32(_data, (int)entryOffset + 4);
                entry.Type = BitConverter.ToUInt32(_data, (int)entryOffset + 12);
                entry.SizeOfData = BitConverter.ToUInt32(_data, (int)entryOffset + 16);
                entry.AddressOfRawData = BitConverter.ToUInt32(_data, (int)entryOffset + 20);
                entry.PointerToRawData = BitConverter.ToUInt32(_data, (int)entryOffset + 24);

                // CodeView 条目（Type=2）：数据块开头是 4 字节签名
                if (entry.Type == 2 && entry.PointerToRawData != 0 && entry.PointerToRawData + 4 <= _data.Length)
                {
                    entry.Signature = Encoding.ASCII.GetString(_data, (int)entry.PointerToRawData, 4);

                    uint skip = 0;

                    if (entry.Signature == "RSDS")
                        skip = 24;   // 4 签名 + 16 GUID + 4 Age，后面是 PDB 路径
                    else if (entry.Signature == "NB10")
                        skip = 16;   // 4 签名 + 4 Offset + 4 Timestamp + 4 Age

                    if (skip > 0)
                        entry.PdbPath = ReadAsciiStringAtOffset(entry.PointerToRawData + skip);
                }

                debug.Entries.Add(entry);
            }

            return debug;
        }

        public CertificateData ParseCertificates(OptionalHeaderData header)
        {
            if (header.DataDirectories.Count < 5)
                return null;

            DataDirectoryEntry certDir = header.DataDirectories[4];

            if (certDir.VirtualAddress == 0)
                return null;

            // 证书表特殊：VirtualAddress 直接是文件偏移，不是 RVA
            uint certOffset = certDir.VirtualAddress;

            uint endOffset = certOffset + certDir.Size;

            if (endOffset > _data.Length)
                endOffset = (uint)_data.Length;

            var certificates = new CertificateData();

            uint currentOffset = certOffset;

            while (currentOffset + 8 <= endOffset)
            {
                uint length = BitConverter.ToUInt32(_data, (int)currentOffset + 0);
                ushort revision = BitConverter.ToUInt16(_data, (int)currentOffset + 4);
                ushort certificateType = BitConverter.ToUInt16(_data, (int)currentOffset + 6);

                if (length < 8)
                    break;

                if (currentOffset + length > endOffset)
                    break;

                var entry = new CertificateEntryData();
                entry.Length = length;
                entry.Revision = revision;
                entry.CertificateType = certificateType;

                certificates.Entries.Add(entry);

                // 条目按 8 字节对齐，dwLength 不含填充，前进量要对齐到 8
                currentOffset += (length + 7) & ~7u;
            }

            return certificates;
        }

        public List<DelayImportData> ParseDelayImports(OptionalHeaderData header, List<SectionHeaderData> sections)
        {
            var imports = new List<DelayImportData>();

            if (header.DataDirectories.Count < 14)
                return imports;

            DataDirectoryEntry delayDir = header.DataDirectories[13];

            if (delayDir.VirtualAddress == 0)
                return imports;

            uint descriptorRva = delayDir.VirtualAddress;

            while (true)
            {
                uint descriptorOffset = RvaToFileOffSet(descriptorRva, sections);

                if (descriptorOffset == 0 || descriptorOffset + 32 > _data.Length)
                    break;

                bool allZero = true;

                for (int i = 0; i < 32; i++)
                {
                    if (_data[(int)descriptorOffset + i] != 0)
                    {
                        allZero = false;
                        break;
                    }
                }

                if (allZero)
                    break;

                uint attributes = BitConverter.ToUInt32(_data, (int)descriptorOffset + 0);
                uint nameRva = BitConverter.ToUInt32(_data, (int)descriptorOffset + 4);
                // +8 phmod、+20 pBoundIAT、+24 pUnloadIAT 运行时才用，跳过
                uint pIatRva = BitConverter.ToUInt32(_data, (int)descriptorOffset + 12);
                uint pIntRva = BitConverter.ToUInt32(_data, (int)descriptorOffset + 16);
                uint timestamp = BitConverter.ToUInt32(_data, (int)descriptorOffset + 28);

                var import = new DelayImportData();

                import.Attributes = attributes;
                import.Timestamp = timestamp;

                string dllName = ReadAsciiString(nameRva, sections);

                if (dllName == null)
                    break;

                import.DllName = dllName;

                uint thunkRva = pIntRva;

                if (thunkRva == 0)
                    thunkRva = pIatRva;

                if (thunkRva == 0)
                    break;

                // grAttrs 位 0 为 0 时地址是 VA（老格式，几乎绝迹），这里全按 RVA 处理
                import.FunctionNames = ReadThunkNames(thunkRva, header.Magic, sections);

                imports.Add(import);
                descriptorRva += 32;
            }

            return imports;
        }

        private ResourceDirectoryData ParseResourceDirectory(uint baseOffset, uint dirOffset, int depth)
        {
            // 防止损坏文件里目录互相指向导致无限递归
            if (depth > 16)
                return null;

            if (dirOffset + 16 > _data.Length)
                return null;

            // +0 Characteristics、+4 TimeDateStamp、+8/+10 版本号 用不上，跳过
            ushort numberOfNamedEntries = BitConverter.ToUInt16(_data, (int)dirOffset + 12);
            ushort numberOfIdEntries = BitConverter.ToUInt16(_data, (int)dirOffset + 14);

            int totalEntries = numberOfNamedEntries + numberOfIdEntries;

            if (dirOffset + 16 + (uint)(totalEntries * 8) > _data.Length)
                return null;

            var directory = new ResourceDirectoryData();

            uint entryOffset = dirOffset + 16;

            for (int i = 0; i < totalEntries; i++)
            {
                uint nameField = BitConverter.ToUInt32(_data, (int)entryOffset + i * 8);
                uint offsetField = BitConverter.ToUInt32(_data, (int)entryOffset + i * 8 + 4);

                string entryName = null;
                uint entryId = 0;
                bool isId = true;

                if ((nameField & 0x80000000) != 0)
                {
                    entryName = ReadResourceString(baseOffset + (nameField & 0x7FFFFFFF));
                    isId = false;
                }
                else
                {
                    entryId = nameField & 0xFFFF;
                }

                if ((offsetField & 0x80000000) != 0)
                {
                    var sub = ParseResourceDirectory(baseOffset, baseOffset + (offsetField & 0x7FFFFFFF), depth + 1);

                    if (sub == null)
                        continue;

                    sub.Name = entryName;
                    sub.Id = entryId;
                    sub.IsId = isId;

                    directory.SubDirectories.Add(sub);
                }
                else
                {
                    uint dataOffset = baseOffset + offsetField;

                    if (dataOffset + 16 > _data.Length)
                        continue;

                    var entry = new ResourceEntryData();

                    entry.Name = entryName;
                    entry.Id = entryId;
                    entry.IsId = isId;

                    entry.OffsetToData = BitConverter.ToUInt32(_data, (int)dataOffset + 0);
                    entry.Size = BitConverter.ToUInt32(_data, (int)dataOffset + 4);
                    entry.CodePage = BitConverter.ToUInt32(_data, (int)dataOffset + 8);
                    // +12 Reserved 用不上

                    directory.DataEntries.Add(entry);
                }
            }

            return directory;
        }

        private string ReadResourceString(uint offset)
        {
            if (offset + 2 > _data.Length)
                return null;

            ushort length = BitConverter.ToUInt16(_data, (int)offset);

            if (offset + 2 + length * 2 > _data.Length)
                return null;

            // 资源名字是 UTF-16，每字符 2 字节，长度在头 2 字节里，不是 \0 结尾
            return Encoding.Unicode.GetString(_data, (int)offset + 2, length * 2);
        }

        private List<string> ReadThunkNames(uint thunkRva, ushort magic, List<SectionHeaderData> sections)
        {
            var names = new List<string>();

            uint thunkOffset = RvaToFileOffSet(thunkRva, sections);

            if (thunkOffset == 0)
                return names;

            int thunkSize = 4;
            ulong ordinalFlag = 0x80000000UL;

            if (magic == 0x20B)
            {
                thunkSize = 8;
                ordinalFlag = 0x8000000000000000UL;
            }

            int index = 0;

            while (true)
            {
                uint currentOffset = thunkOffset + (uint)(index * thunkSize);

                if (currentOffset + thunkSize > _data.Length)
                    break;

                ulong thunk;

                if (thunkSize == 4)
                    thunk = BitConverter.ToUInt32(_data, (int)currentOffset);
                else
                    thunk = BitConverter.ToUInt64(_data, (int)currentOffset);

                if (thunk == 0)
                    break;

                if ((thunk & ordinalFlag) != 0)
                {
                    ulong ordinal = thunk & ~ordinalFlag;
                    names.Add("#" + ordinal);
                }
                else
                {
                    string funcName = ReadAsciiString((uint)thunk + 2, sections);

                    if (funcName != null)
                        names.Add(funcName);
                }

                index++;
            }

            return names;
        }

        private string ReadAsciiString(uint rva, List<SectionHeaderData> sections)
        {
            uint offset = RvaToFileOffSet(rva, sections);

            if (offset == 0)
                return null;

            return ReadAsciiStringAtOffset(offset);
        }

        private string ReadAsciiStringAtOffset(uint offset)
        {
            if (offset >= _data.Length)
                return null;

            int length = 0;

            while ((int)offset + length < _data.Length && _data[(int)offset + length] != 0)
                length++;

            return Encoding.ASCII.GetString(_data, (int)offset, length);
        }
    }

    internal class Program
    {
        private static readonly string[] DataDirectoryNames =
        {
            "Export", "Import", "Resource", "Exception", "Security",
            "Base Relocation", "Debug", "Architecture", "Global Pointer",
            "TLS", "Load Config", "Bound Import", "IAT", "Delay Import", "CLR"
        };

        public static void Main(string[] args)
        {
            string path;

            if (args.Length > 0)
            {
                path = args[0];
            }
            else
            {
                Console.Write("请输入 PE 文件路径: ");
                path = Console.ReadLine() ?? "";
            }

            if (string.IsNullOrEmpty(path))
            {
                Console.WriteLine("路径不能为空");
                return;
            }

            if (!File.Exists(path))
            {
                Console.WriteLine("文件不存在: " + path);
                return;
            }

            byte[] data = File.ReadAllBytes(path);

            var validator = new PEValidator(data);

            if (!validator.DOSCheck())
            {
                Console.WriteLine("不是有效的 DOS 头");
                return;
            }

            if (!validator.NTcheck())
            {
                Console.WriteLine("不是有效的 NT 头");
                return;
            }

            var parser = new PEParser(data);

            FileHeaderData fileHeader = parser.ParseFileHeader();
            OptionalHeaderData optional = parser.ParseOptionalHeader();

            if (fileHeader == null || optional == null)
            {
                Console.WriteLine("文件头或可选头解析失败");
                return;
            }

            List<SectionHeaderData> sections = parser.ParseSectionHeaders(fileHeader.NumberOfSections, fileHeader.SizeOfOptionalHeader);

            PrintFileInfo(path, data);
            PrintFileHeader(fileHeader);
            PrintOptionalHeader(optional);
            PrintSections(sections);
            PrintImports(parser.ParseImports(optional, sections));
            PrintExports(parser.ParseExports(optional, sections));
            PrintResources(parser.ParseResources(optional, sections));
            PrintRelocations(parser.ParseRelocations(optional, sections));
            PrintTls(parser.ParseTls(optional, sections));
            PrintDebug(parser.ParseDebug(optional, sections));
            PrintCertificates(parser.ParseCertificates(optional));
            PrintDelayImports(parser.ParseDelayImports(optional, sections));
        }

        private static void PrintBlockHeader(string title)
        {
            Console.WriteLine();
            Console.WriteLine("=== " + title + " ===");
        }

        private static void PrintField(string name, string value)
        {
            Console.WriteLine($"  {name,-32}{value}");
        }

        private static void PrintFileInfo(string path, byte[] data)
        {
            PrintBlockHeader("File Info");
            PrintField("File Name", Path.GetFileName(path));
            PrintField("File Path", path);
            PrintField("File Size", $"0x{data.Length:X8} ({data.Length} bytes)");
            PrintField("MD5", Convert.ToHexString(MD5.HashData(data)));
            PrintField("SHA1", Convert.ToHexString(SHA1.HashData(data)));
            PrintField("SHA256", Convert.ToHexString(SHA256.HashData(data)));
        }

        private static void PrintFileHeader(FileHeaderData fileHeader)
        {
            PrintBlockHeader("File Header");
            PrintField("Machine", $"0x{fileHeader.Machine:X4}");
            PrintField("Number of Sections", $"0x{fileHeader.NumberOfSections:X4}");
            PrintField("Time Date Stamp", $"0x{fileHeader.TimeDateStamp:X8}");
            PrintField("Pointer to Symbol Table", $"0x{fileHeader.PointerToSymbolTable:X8}");
            PrintField("Number of Symbols", $"0x{fileHeader.NumberOfSymbols:X8}");
            PrintField("Size of Optional Header", $"0x{fileHeader.SizeOfOptionalHeader:X4}");
            PrintField("Characteristics", $"0x{fileHeader.Characteristics:X4}");
        }

        private static void PrintOptionalHeader(OptionalHeaderData optional)
        {
            PrintBlockHeader("Optional Header");
            PrintField("Magic", $"0x{optional.Magic:X4}");
            PrintField("Major Linker Version", $"0x{optional.MajorLinkerVersion:X2}");
            PrintField("Minor Linker Version", $"0x{optional.MinorLinkerVersion:X2}");
            PrintField("Size of Code", $"0x{optional.SizeOfCode:X8}");
            PrintField("Size of Initialized Data", $"0x{optional.SizeOfInitializedData:X8}");
            PrintField("Size of Uninitialized Data", $"0x{optional.SizeOfUninitializedData:X8}");
            PrintField("Address of Entry Point", $"0x{optional.AddressOfEntryPoint:X8}");
            PrintField("Base of Code", $"0x{optional.BaseOfCode:X8}");

            if (optional.BaseOfData != null)
                PrintField("Base of Data", $"0x{optional.BaseOfData:X8}");

            if (optional.Magic == 0x10B)
                PrintField("Image Base", $"0x{optional.ImageBase:X8}");
            else
                PrintField("Image Base", $"0x{optional.ImageBase:X16}");

            PrintField("Section Alignment", $"0x{optional.SectionAlignment:X8}");
            PrintField("File Alignment", $"0x{optional.FileAlignment:X8}");
            PrintField("Major OS Version", $"0x{optional.MajorOperatingSystemVersion:X4}");
            PrintField("Minor OS Version", $"0x{optional.MinorOperatingSystemVersion:X4}");
            PrintField("Major Image Version", $"0x{optional.MajorImageVersion:X4}");
            PrintField("Minor Image Version", $"0x{optional.MinorImageVersion:X4}");
            PrintField("Major Subsystem Version", $"0x{optional.MajorSubsystemVersion:X4}");
            PrintField("Minor Subsystem Version", $"0x{optional.MinorSubsystemVersion:X4}");
            PrintField("Win32 Version Value", $"0x{optional.Win32VersionValue:X8}");
            PrintField("Size of Image", $"0x{optional.SizeOfImage:X8}");
            PrintField("Size of Headers", $"0x{optional.SizeOfHeaders:X8}");
            PrintField("Checksum", $"0x{optional.CheckSum:X8}");
            PrintField("Subsystem", $"0x{optional.Subsystem:X4}");
            PrintField("DLL Characteristics", $"0x{optional.DllCharacteristics:X4}");
            PrintField("Size of Stack Reserve", $"0x{optional.SizeOfStackReserve:X16}");
            PrintField("Size of Stack Commit", $"0x{optional.SizeOfStackCommit:X16}");
            PrintField("Size of Heap Reserve", $"0x{optional.SizeOfHeapReserve:X16}");
            PrintField("Size of Heap Commit", $"0x{optional.SizeOfHeapCommit:X16}");
            PrintField("Loader Flags", $"0x{optional.LoaderFlags:X8}");
            PrintField("Number of RVA and Sizes", $"0x{optional.NumberOfRvaAndSizes:X8}");
            PrintDataDirectories(optional);
        }

        private static void PrintDataDirectories(OptionalHeaderData optional)
        {
            Console.WriteLine();
            Console.WriteLine("  Data Directories");

            for (int i = 0; i < optional.DataDirectories.Count; i++)
            {
                DataDirectoryEntry dir = optional.DataDirectories[i];
                string name = i < DataDirectoryNames.Length ? DataDirectoryNames[i] : "Unknown";
                Console.WriteLine($"  {i,2}  {name,-16} RVA: 0x{dir.VirtualAddress:X8}  Size: 0x{dir.Size:X8}");
            }
        }

        private static void PrintSections(List<SectionHeaderData> sections)
        {
            PrintBlockHeader("Sections");
            Console.WriteLine("  Name      VirtualSize  VirtualAddress  RawSize     RawOffset   Characteristics");

            foreach (var section in sections)
            {
                Console.WriteLine($"  {section.Name,-8}  0x{section.VirtualSize:X8}   0x{section.VirtualAddress:X8}  0x{section.SizeOfRawData:X8}  0x{section.PointerToRawData:X8}  0x{section.Characteristics:X8}");
            }
        }

        private static void PrintImports(List<ImportData> imports)
        {
            PrintBlockHeader("Imports");

            if (imports.Count == 0)
            {
                Console.WriteLine("  (none)");
                return;
            }

            foreach (var import in imports)
            {
                Console.WriteLine($"  {import.DllName}");

                foreach (string functionName in import.FunctionNames)
                {
                    Console.WriteLine($"    {functionName}");
                }

                Console.WriteLine();
            }
        }

        private static void PrintExports(ExportData export)
        {
            PrintBlockHeader("Exports");

            if (export == null)
            {
                Console.WriteLine("  (none)");
                return;
            }

            PrintField("Dll Name", export.DllName);
            PrintField("Ordinal Base", $"0x{export.OrdinalBase:X8}");
            PrintField("Number of Functions", $"0x{export.Functions.Count:X8}");
            Console.WriteLine();

            foreach (var function in export.Functions)
            {
                string name = function.Name;

                if (function.ForwarderName != null)
                    name = "-> " + function.ForwarderName;

                if (string.IsNullOrEmpty(name))
                    name = "(unnamed)";

                Console.WriteLine($"  {function.Ordinal,8}  0x{function.Address:X8}  {name}");
            }
        }

        private static void PrintResources(ResourceDirectoryData root)
        {
            PrintBlockHeader("Resources");

            if (root == null)
            {
                Console.WriteLine("  (none)");
                return;
            }

            foreach (var type in root.SubDirectories)
            {
                Console.WriteLine($"  Type: {ResourceTypeName(type)}");
                PrintResourceChildren(type, 4);
            }
        }

        private static void PrintResourceChildren(ResourceDirectoryData directory, int indent)
        {
            foreach (var data in directory.DataEntries)
            {
                Console.WriteLine($"{new string(' ', indent)}Data: RVA 0x{data.OffsetToData:X8}  Size 0x{data.Size:X8}");
            }

            foreach (var sub in directory.SubDirectories)
            {
                Console.WriteLine($"{new string(' ', indent)}{ResourceEntryLabel(sub)}");
                PrintResourceChildren(sub, indent + 2);
            }
        }

        private static string ResourceEntryLabel(ResourceDirectoryData directory)
        {
            if (directory.IsId)
                return $"ID 0x{directory.Id:X4}";

            return directory.Name;
        }

        private static string ResourceTypeName(ResourceDirectoryData type)
        {
            if (!type.IsId)
                return type.Name;

            switch (type.Id)
            {
                case 1: return "Cursor";
                case 2: return "Bitmap";
                case 3: return "Icon";
                case 4: return "Menu";
                case 5: return "Dialog";
                case 6: return "String Table";
                case 7: return "Font Directory";
                case 8: return "Font";
                case 9: return "Accelerator";
                case 10: return "RC Data";
                case 11: return "Message Table";
                case 12: return "Group Cursor";
                case 14: return "Group Icon";
                case 16: return "Version Info";
                case 24: return "Manifest";
                default: return $"ID 0x{type.Id:X4}";
            }
        }

        private static void PrintRelocations(RelocationData relocations)
        {
            PrintBlockHeader("Relocations");

            if (relocations == null || relocations.Blocks.Count == 0)
            {
                Console.WriteLine("  (none)");
                return;
            }

            int blockIndex = 0;

            foreach (var block in relocations.Blocks)
            {
                Console.WriteLine($"  Block {blockIndex}  Page RVA: 0x{block.PageRva:X8}  Entries: {block.Entries.Count}");

                foreach (var entry in block.Entries)
                {
                    Console.WriteLine($"    Type 0x{entry.Type:X4} ({RelocationTypeName(entry.Type)})  RVA: 0x{entry.Rva:X8}");
                }

                blockIndex++;
            }
        }

        private static string RelocationTypeName(ushort type)
        {
            switch (type)
            {
                case 0: return "ABSOLUTE";
                case 3: return "HIGHLOW";
                case 10: return "DIR64";
                default: return "UNKNOWN";
            }
        }

        private static void PrintTls(TlsData tls)
        {
            PrintBlockHeader("TLS");

            if (tls == null)
            {
                Console.WriteLine("  (none)");
                return;
            }

            PrintField("Start Address of Raw Data", $"0x{tls.StartAddressOfRawData:X16}");
            PrintField("End Address of Raw Data", $"0x{tls.EndAddressOfRawData:X16}");
            PrintField("Address of Index", $"0x{tls.AddressOfIndex:X16}");
            PrintField("Address of Callbacks", $"0x{tls.AddressOfCallbacks:X16}");
            PrintField("Size of Zero Fill", $"0x{tls.SizeOfZeroFill:X8}");
            PrintField("Characteristics", $"0x{tls.Characteristics:X8}");

            if (tls.EndAddressOfRawData >= tls.StartAddressOfRawData)
                PrintField("Template Size", $"0x{tls.EndAddressOfRawData - tls.StartAddressOfRawData:X8}");

            if (tls.CallbackAddresses.Count > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  Callbacks:");

                foreach (ulong callback in tls.CallbackAddresses)
                {
                    Console.WriteLine($"    0x{callback:X16}");
                }
            }
        }

        private static void PrintDebug(DebugData debug)
        {
            PrintBlockHeader("Debug Directory");

            if (debug == null || debug.Entries.Count == 0)
            {
                Console.WriteLine("  (none)");
                return;
            }

            int index = 0;

            foreach (var entry in debug.Entries)
            {
                Console.WriteLine($"  Entry {index}  Type: 0x{entry.Type:X8} ({DebugTypeName(entry.Type)})");
                PrintField("Time Date Stamp", $"0x{entry.TimeDateStamp:X8}");
                PrintField("Size of Data", $"0x{entry.SizeOfData:X8}");
                PrintField("Address of Raw Data", $"0x{entry.AddressOfRawData:X8}");
                PrintField("Pointer to Raw Data", $"0x{entry.PointerToRawData:X8}");

                if (entry.Signature != null)
                    PrintField("Signature", entry.Signature);

                if (entry.PdbPath != null)
                    PrintField("PDB Path", entry.PdbPath);

                index++;
            }
        }

        private static string DebugTypeName(uint type)
        {
            switch (type)
            {
                case 2: return "CODEVIEW";
                case 3: return "FPO";
                case 4: return "MISC";
                case 5: return "EXCEPTION";
                case 6: return "BBT";
                case 12: return "REPRO";
                case 16: return "POGO";
                default: return "UNKNOWN";
            }
        }

        private static void PrintCertificates(CertificateData certificates)
        {
            PrintBlockHeader("Certificates");

            if (certificates == null || certificates.Entries.Count == 0)
            {
                Console.WriteLine("  (none)");
                return;
            }

            int index = 0;

            foreach (var entry in certificates.Entries)
            {
                Console.WriteLine($"  Entry {index}  Length: 0x{entry.Length:X8}  Revision: 0x{entry.Revision:X4}  Type: 0x{entry.CertificateType:X4} ({CertificateTypeName(entry.CertificateType)})");
                index++;
            }
        }

        private static string CertificateTypeName(ushort type)
        {
            switch (type)
            {
                case 1: return "X.509";
                case 2: return "PKCS Signed Data";
                case 14: return "EFI Certificate";
                default: return "UNKNOWN";
            }
        }

        private static void PrintDelayImports(List<DelayImportData> imports)
        {
            PrintBlockHeader("Delay Imports");

            if (imports.Count == 0)
            {
                Console.WriteLine("  (none)");
                return;
            }

            foreach (var import in imports)
            {
                PrintField("Dll Name", import.DllName);
                PrintField("Attributes", $"0x{import.Attributes:X8}");
                PrintField("Timestamp", $"0x{import.Timestamp:X8}");
                Console.WriteLine();

                foreach (string functionName in import.FunctionNames)
                {
                    Console.WriteLine($"    {functionName}");
                }

                Console.WriteLine();
            }
        }
    }
}