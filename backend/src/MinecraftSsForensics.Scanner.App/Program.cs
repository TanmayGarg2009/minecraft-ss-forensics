using System.Text;
using MinecraftSsForensics.Scanner.Cli;
using MinecraftSsForensics.Scanner.Engine;

namespace MinecraftSsForensics.Scanner.App;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            if (args.Length > 0)
            {
                return await HeadlessCli.RunAsync(args, Console.Out, Console.Error);
            }

            return await TerminalUi.RunInteractiveAsync();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Fatal error: {ex.Message}");
            return 1;
        }
    }
}
