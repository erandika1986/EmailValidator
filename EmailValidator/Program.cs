// See https://aka.ms/new-console-template for more information
using EmailValidator;

var validator = new MailboxValidator("verify@yourdomain.com");

// Test emails
string[] testEmails = {
                "erandika1986@gmail.com",
                "erandika34@yahoo.com",
                "xxxYYYhhhaEran@gmail.com",
                "xxxYYYhhhaEran@yahoo.com",
                "invalid-email",
                "user@nonexistentdomain12345.com"
            };

foreach (var email in testEmails)
{
    Console.WriteLine($"\nValidating: {email}");
    Console.WriteLine(new string('-', 50));

    var result = await validator.ValidateEmailAsync(email);

    Console.WriteLine($"Valid: {result.IsValid}");
    Console.WriteLine($"Syntax Valid: {result.SyntaxValid}");
    Console.WriteLine($"Domain Exists: {result.DomainExists}");
    Console.WriteLine($"MX Records: {result.MxRecordExists}");
    Console.WriteLine($"SMTP Check: {result.SmtpCheckPassed}");
    Console.WriteLine($"Message: {result.Message}");

    if (result.MxRecords != null && result.MxRecords.Length > 0)
    {
        Console.WriteLine($"MX Servers: {string.Join(", ", result.MxRecords)}");
    }
}

Console.WriteLine("\nPress any key to exit...");
Console.ReadKey();
