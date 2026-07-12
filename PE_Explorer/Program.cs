namespace PE_explorer;

internal class Program
{
    public static void Main(string[] args)
    {
        PathValidator.PathCheck(out string path);
        byte[] filedata = PEReader.ReadImageFileHeader(path);
        ImageFileHeader file = new ImageFileHeader(filedata);
        byte[] sizeofoptionalheader = PEReader.ReadOptionalHeader(path, file.SizeOfOptionalHeader);
        AnalysisOptionalHeader optional = new AnalysisOptionalHeader(sizeofoptionalheader);
        Console.WriteLine(file.Machine);
        Console.WriteLine(file.NumberOfSections);
        Console.WriteLine(file.TimeDateStamp);
        Console.WriteLine(file.PointerToSymbolTable);
        Console.WriteLine(file.NumberOfSymbols);
        Console.WriteLine(file.SizeOfOptionalHeader);
        Console.WriteLine(file.Characteristics);
        Console.WriteLine(optional.Magic);
        Console.WriteLine(optional.AddressOfEntryPoint);
        Console.WriteLine(optional.ImageBase);
        Console.WriteLine(optional.SectionAlignment);
        Console.WriteLine(optional.FileAlignment);
        Console.WriteLine(optional.SizeOfImage);
        Console.WriteLine(optional.SizeOfHeaders);
        Console.WriteLine(optional.NumberOfRvaAndSizes);
        for (int i = 0; i < file.NumberOfSections; i++)
        {
            byte[] sectionData = PEReader.ReadSectionHeader(
                path,
                file.SizeOfOptionalHeader,
                i);

            ImageSectionHeader section = new ImageSectionHeader(sectionData);

            Console.WriteLine($"Section {i + 1}");
            Console.WriteLine(section.Name);
            Console.WriteLine(section.VirtualSize);
            Console.WriteLine(section.VirtualAddress);
            Console.WriteLine(section.SizeOfRawData);
            Console.WriteLine(section.PointerToRawData);
            Console.WriteLine(section.Characteristics);
            Console.WriteLine();
        }
    }
}
