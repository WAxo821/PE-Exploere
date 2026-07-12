namespace PE_explorer;

public class PEReader
{
    public static bool IsPEFile(string path)
    {
        using var stream = File.OpenRead(path);
        byte[] mz = new byte[2];
        stream.Read(mz, 0, 2);
        stream.Seek(0x3C, SeekOrigin.Begin);
        byte[] e_lfanew = new byte[4];
        stream.Read(e_lfanew, 0, 4);
        int nt = BitConverter.ToInt32(e_lfanew, 0);
        stream.Seek(nt + 4, SeekOrigin.Begin);
        byte[] ntHeader = new byte[4];
        stream.Read(ntHeader, 0, 4);
        if (mz[0] != 0x4D || mz[1] != 0x5A)
            return false;
        else if (ntHeader[0] != 0x50 || ntHeader[1] != 0x45)
            return false;
        else
            return true;
    }

    public static byte[] ReadImageFileHeader(string path)
    {
        using var stream = File.OpenRead(path);
        byte[] e_lfanew = new byte[4];
        stream.Seek(0x3C, SeekOrigin.Begin);
        stream.Read(e_lfanew, 0, 4);
        int nt = BitConverter.ToInt32(e_lfanew, 0);
        stream.Seek(nt + 4, SeekOrigin.Begin);
        byte[] imageFileHeader = new byte[20];
        stream.Read(imageFileHeader, 0, 20);
        return imageFileHeader;
    }

    public static byte[] ReadOptionalHeader(string path, ushort size)
    {
        using var stream = File.OpenRead(path);
        byte[] e_lfanew = new byte[4];
        stream.Seek(0x3C, SeekOrigin.Begin);
        stream.Read(e_lfanew, 0, 4);
        int nt = BitConverter.ToInt32(e_lfanew, 0);
        stream.Seek(nt + 24, SeekOrigin.Begin);
        byte[] optionalHeader = new byte[size];
        stream.Read(optionalHeader, 0, size);
        return optionalHeader;
    }

    public static byte[] ReadSectionHeader(string path, ushort sizeOfOptionalHeader, int index)
    {
        using var stream = File.OpenRead(path);
        byte[] e_lfanew = new byte[4];
        stream.Seek(0x3C, SeekOrigin.Begin);
        stream.Read(e_lfanew, 0, 4);
        int nt = BitConverter.ToInt32(e_lfanew, 0);
        stream.Seek(nt + 24 + sizeOfOptionalHeader + index * 40, SeekOrigin.Begin);
        byte[] sectionHeader = new byte[40];
        stream.Read(sectionHeader, 0, 40);
        return sectionHeader;
    }
}
