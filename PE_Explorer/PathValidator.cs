namespace PE_explorer;

internal class PathValidator
{
    public static bool PathCheck(out string outPath)
    {
        Console.WriteLine("请输入目标地址");
        string targetPath = Console.ReadLine() ?? "";
        bool exists = File.Exists(targetPath);
        bool peFile = exists && PEReader.IsPEFile(targetPath);

        while (true)
        {
            if (string.IsNullOrWhiteSpace(targetPath))
            {
                Console.WriteLine("文件路径为空，请重新输入");
                targetPath = Console.ReadLine() ?? "";
                exists = File.Exists(targetPath);
                peFile = exists && PEReader.IsPEFile(targetPath);
            }
            else if (!exists)
            {
                Console.WriteLine("目标程序不存在，请重新输入路径");
                targetPath = Console.ReadLine() ?? "";
                exists = File.Exists(targetPath);
                peFile = exists && PEReader.IsPEFile(targetPath);
            }
            else if (!peFile)
            {
                Console.WriteLine("PE校验失败，请重新输入路径");
                targetPath = Console.ReadLine() ?? "";
                exists = File.Exists(targetPath);
                peFile = exists && PEReader.IsPEFile(targetPath);
            }
            else
            {
                break;
            }
        }

        outPath = targetPath;
        return true;
    }
}
