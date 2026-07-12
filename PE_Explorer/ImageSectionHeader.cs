using System.Text;

namespace PE_explorer;

internal class ImageSectionHeader
{
    public string Name;
    public uint VirtualSize;
    public uint VirtualAddress;
    public uint SizeOfRawData;
    public uint PointerToRawData;
    public uint PointerToRelocations;
    public uint PointerToLinenumbers;
    public ushort NumberOfRelocations;
    public ushort NumberOfLinenumbers;
    public uint Characteristics;

    public ImageSectionHeader(byte[] data)
    {
        Name = Encoding.ASCII.GetString(data, 0, 8).TrimEnd('\0');
        VirtualSize = BitConverter.ToUInt32(data, 8);
        VirtualAddress = BitConverter.ToUInt32(data, 12);
        SizeOfRawData = BitConverter.ToUInt32(data, 16);
        PointerToRawData = BitConverter.ToUInt32(data, 20);
        PointerToRelocations = BitConverter.ToUInt32(data, 24);
        PointerToLinenumbers = BitConverter.ToUInt32(data, 28);
        NumberOfRelocations = BitConverter.ToUInt16(data, 32);
        NumberOfLinenumbers = BitConverter.ToUInt16(data, 34);
        Characteristics = BitConverter.ToUInt32(data, 36);
    }
}
