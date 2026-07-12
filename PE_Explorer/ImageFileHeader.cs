namespace PE_explorer;

internal class ImageFileHeader
{
    public ushort Machine;
    public ushort NumberOfSections;
    public uint TimeDateStamp;
    public uint PointerToSymbolTable;
    public uint NumberOfSymbols;
    public ushort SizeOfOptionalHeader;
    public ushort Characteristics;

    public ImageFileHeader(byte[] data)
    {
        Machine = BitConverter.ToUInt16(data, 0);
        NumberOfSections = BitConverter.ToUInt16(data, 2);
        TimeDateStamp = BitConverter.ToUInt32(data, 4);
        PointerToSymbolTable = BitConverter.ToUInt32(data, 8);
        NumberOfSymbols = BitConverter.ToUInt32(data, 12);
        SizeOfOptionalHeader = BitConverter.ToUInt16(data, 16);
        Characteristics = BitConverter.ToUInt16(data, 18);
    }
}
