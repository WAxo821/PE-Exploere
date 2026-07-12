namespace PE_explorer;

internal class AnalysisOptionalHeader
{
    public ushort Magic;
    public uint AddressOfEntryPoint;
    public ulong ImageBase;
    public uint SectionAlignment;
    public uint FileAlignment;
    public uint SizeOfImage;
    public uint SizeOfHeaders;
    public uint NumberOfRvaAndSizes;

    public AnalysisOptionalHeader(byte[] data)
    {
        Magic = BitConverter.ToUInt16(data, 0);
        AddressOfEntryPoint = BitConverter.ToUInt32(data, 16);
        ImageBase = BitConverter.ToUInt64(data, 24);
        SectionAlignment = BitConverter.ToUInt32(data, 32);
        FileAlignment = BitConverter.ToUInt32(data, 36);
        SizeOfImage = BitConverter.ToUInt32(data, 56);
        SizeOfHeaders = BitConverter.ToUInt32(data, 60);
        NumberOfRvaAndSizes = BitConverter.ToUInt32(data, 108);
    }
}
