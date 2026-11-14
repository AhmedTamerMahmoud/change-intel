using System.Diagnostics;
using System.IO;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class UsersController : Controller
{
    public IActionResult Search([FromQuery] string name, SqlConnection conn)
    {
        // ruleid: sg-cs-sqli
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);
        // ok: sg-cs-sqli
        var cmd2 = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn);
        cmd2.Parameters.AddWithValue("@name", name);
        return Ok();
    }

    public IActionResult Find(SqlConnection conn)
    {
        string id = Request.Query["id"];
        // ruleid: sg-cs-sqli
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE Id = {id}", conn);
        return Ok();
    }

    public IActionResult Ping([FromQuery] string host)
    {
        // ruleid: sg-cs-command-injection
        Process.Start("cmd.exe", "/c ping " + host);
        return Ok();
    }

    public IActionResult Download([FromQuery] string file)
    {
        // ruleid: sg-cs-path-traversal
        var bytes = File.ReadAllBytes(Path.Combine("/srv/files", file));
        // ok: sg-cs-path-traversal
        var safe = File.ReadAllBytes(Path.Combine("/srv/files", Path.GetFileName(file)));
        return Ok();
    }

    public async Task<IActionResult> Fetch([FromQuery] string url, HttpClient client)
    {
        // ruleid: sg-cs-ssrf
        var body = await client.GetStringAsync(url);
        // ok: sg-cs-ssrf
        var fixedBody = await client.GetStringAsync("https://api.example.com/health");
        return Ok();
    }

    public IActionResult Back([FromQuery] string returnUrl)
    {
        // ruleid: sg-cs-open-redirect
        return Redirect(returnUrl);
    }

    public IActionResult Home([FromQuery] string returnUrl)
    {
        // ok: sg-cs-open-redirect
        return LocalRedirect(returnUrl);
    }

    public object Load(Stream s)
    {
        // ruleid: sg-cs-insecure-deserialization
        var f = new BinaryFormatter();
        return f.Deserialize(s);
    }
}
