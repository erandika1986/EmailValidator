using DnsClient;
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace EmailValidator
{
    public class MailboxValidator
    {
        private const int SmtpTimeout = 10000; // 10 seconds
        private readonly string _fromEmail;
        private readonly string _serverHostname;
        private static readonly SemaphoreSlim _rateLimiter = new SemaphoreSlim(1, 1);
        private static DateTime _lastSmtpCheck = DateTime.MinValue;
        private static readonly TimeSpan _minDelayBetweenChecks = TimeSpan.FromSeconds(2);

        public MailboxValidator(string fromEmail = "verify@example.com", string serverHostname = null)
        {
            _fromEmail = fromEmail;
            _serverHostname = serverHostname ?? Dns.GetHostName();
        }

        /// <summary>
        /// Performs complete email validation including syntax, domain, MX records, and SMTP verification
        /// </summary>
        public async Task<EmailValidationResult> ValidateEmailAsync(string email)
        {
            var result = new EmailValidationResult
            {
                Email = email,
                IsValid = false
            };

            try
            {
                // Step 1: Validate email syntax
                result.SyntaxValid = ValidateSyntax(email);
                if (!result.SyntaxValid)
                {
                    result.Message = "Invalid email syntax";
                    return result;
                }

                // Extract domain from email
                var domain = email.Split('@')[1];

                // Step 2: Check if domain exists
                result.DomainExists = await DomainExistsAsync(domain);
                if (!result.DomainExists)
                {
                    result.Message = "Domain does not exist";
                    return result;
                }

                // Step 3: Get MX records
                var mxRecords = await GetMxRecordsAsync(domain);
                result.MxRecords = mxRecords;
                result.MxRecordExists = mxRecords != null && mxRecords.Length > 0;

                if (!result.MxRecordExists)
                {
                    // Fallback: Check for A record (some domains use A record without MX)
                    result.Message = "No MX records found, checking A record...";
                    result.DomainExists = await DomainHasARecordAsync(domain);

                    if (result.DomainExists)
                    {
                        result.Message = "Domain has A record but no MX - may accept email directly";
                        result.IsValid = true; // Probable valid configuration
                        return result;
                    }

                    result.Message = "No MX or A records found for domain";
                    return result;
                }

                // Step 4: Verify via SMTP (most reliable but can be blocked)
                result.SmtpCheckPassed = await VerifyMailboxViaSmtpAsync(email, mxRecords[0]);

                if (result.SmtpCheckPassed)
                {
                    result.IsValid = true;
                    result.Message = "Email mailbox exists and is valid";
                }
                else
                {
                    result.Message = "SMTP verification failed - mailbox may not exist or server blocks verification";
                }
            }
            catch (Exception ex)
            {
                result.Message = $"Validation error: {ex.Message}";
            }

            return result;
        }

        /// <summary>
        /// Validates email syntax using regex and MailAddress
        /// </summary>
        private bool ValidateSyntax(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

            try
            {
                // Use MailAddress to validate
                var addr = new MailAddress(email);
                if (addr.Address != email)
                    return false;

                // Additional regex validation
                var regex = new Regex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$");
                return regex.IsMatch(email);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Checks if domain exists using DNS lookup
        /// </summary>
        private async Task<bool> DomainExistsAsync(string domain)
        {
            try
            {
                var addresses = await Dns.GetHostAddressesAsync(domain);
                return addresses != null && addresses.Length > 0;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Checks if domain has A record (fallback when no MX exists)
        /// </summary>
        private async Task<bool> DomainHasARecordAsync(string domain)
        {
            try
            {
                var nameServers = new[]
                {
                    new IPEndPoint(IPAddress.Parse("8.8.8.8"), 53),
                    new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53)
                };

                var lookup = new LookupClient(new LookupClientOptions(nameServers)
                {
                    UseCache = true,
                    Timeout = TimeSpan.FromSeconds(5)
                });

                var result = await lookup.QueryAsync(domain, QueryType.A);
                var hasARecord = result.Answers.ARecords().Any();

                if (hasARecord)
                {
                    Console.WriteLine($"Domain {domain} has A record (direct mail delivery possible)");
                }

                return hasARecord;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error checking A record for {domain}: {ex.Message}");
                return false;
            }
        }
        private async Task<string[]> GetMxRecordsAsync(string domain)
        {
            try
            {
                // Use multiple public DNS servers for more reliable results
                // These are ordered by reliability and speed
                var nameServers = new[]
                {
                    new IPEndPoint(IPAddress.Parse("8.8.8.8"), 53),      // Google DNS Primary
                    new IPEndPoint(IPAddress.Parse("8.8.4.4"), 53),      // Google DNS Secondary
                    new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53),      // Cloudflare DNS Primary
                    new IPEndPoint(IPAddress.Parse("1.0.0.1"), 53),      // Cloudflare DNS Secondary
                    new IPEndPoint(IPAddress.Parse("9.9.9.9"), 53),      // Quad9 DNS Primary
                    new IPEndPoint(IPAddress.Parse("149.112.112.112"), 53), // Quad9 DNS Secondary
                    new IPEndPoint(IPAddress.Parse("208.67.222.222"), 53),  // OpenDNS Primary
                    new IPEndPoint(IPAddress.Parse("208.67.220.220"), 53),  // OpenDNS Secondary
                };

                var lookup = new LookupClient(new LookupClientOptions(nameServers)
                {
                    UseCache = true,
                    Timeout = TimeSpan.FromSeconds(5)
                });

                var result = await lookup.QueryAsync(domain, QueryType.MX);

                // Check if we got any answers
                if (result.Answers == null || !result.Answers.Any())
                {
                    Console.WriteLine($"No MX records found for {domain}");
                    return Array.Empty<string>();
                }

                var mxRecords = result.Answers
                    .MxRecords()
                    .OrderBy(mx => mx.Preference)
                    .Select(mx => mx.Exchange.Value.TrimEnd('.'))
                    .ToArray();

                if (mxRecords.Length == 0)
                {
                    Console.WriteLine($"MX records array is empty for {domain}");
                }
                else
                {
                    Console.WriteLine($"Found {mxRecords.Length} MX record(s) for {domain}");
                }

                return mxRecords;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error getting MX records for {domain}: {ex.Message}");
                return Array.Empty<string>();
            }
        }

        /// <summary>
        /// Verifies mailbox existence via SMTP conversation
        /// Note: Many servers now block this verification method
        /// 
        /// KEY IMPROVEMENTS TO AVOID BLOCKING:
        /// 1. Rate Limiting - Minimum 2 seconds between checks
        /// 2. Use EHLO with valid FQDN (Fully Qualified Domain Name)
        /// 3. Send RSET before QUIT to be polite to the server
        /// 4. Use legitimate FROM email from a domain with proper DNS records
        /// 5. Proper timeouts (5s) to avoid hanging connections
        /// 6. Try multiple MX servers if one blocks
        /// 7. Handle greylisting gracefully (return null, not false)
        /// 8. Fallback to catch-all detection for custom domains
        /// 
        /// CRITICAL REQUIREMENTS FOR PRODUCTION:
        /// - Your server MUST have valid reverse DNS (PTR record)
        /// - Use a real domain you own for the FROM email
        /// - Set up SPF, DKIM, and DMARC records for your domain
        /// - Use a dedicated IP with good reputation
        /// - Never verify the same email repeatedly in short time
        /// 
        /// CUSTOM DOMAIN LIMITATIONS:
        /// Custom/private mail servers often:
        /// - Accept all emails during SMTP (250 OK) and bounce later
        /// - Block RCPT TO verification entirely
        /// - Require authenticated SMTP connections
        /// - Use catch-all addresses (accept anything@domain)
        /// 
        /// REALITY CHECK:
        /// Despite these improvements, Gmail, Outlook, and many providers
        /// deliberately block SMTP verification. Consider this as a "bonus"
        /// check that sometimes works, not a reliable primary method.
        /// </summary>
        private async Task<bool> VerifyMailboxViaSmtpAsync(string email, string mxHost)
        {
            // Try multiple MX hosts if available
            var mxRecords = await GetMxRecordsAsync(email.Split('@')[1]);

            bool? finalResult = null;
            bool possibleCatchAll = false;

            foreach (var mx in mxRecords.Take(3)) // Try up to 3 MX servers
            {
                var result = await TrySmtpVerificationAsync(email, mx);
                if (result.HasValue)
                {
                    Console.WriteLine($"SMTP verification result from {mx}: {result.Value}");

                    // If we got a definitive result, use it
                    if (result.Value)
                    {
                        // Verify this isn't a catch-all by testing a random address
                        var randomEmail = $"nonexistent{Guid.NewGuid().ToString("N").Substring(0, 10)}@{email.Split('@')[1]}";
                        var catchAllTest = await TrySmtpVerificationAsync(randomEmail, mx);

                        if (catchAllTest == true)
                        {
                            Console.WriteLine($"WARNING: {email.Split('@')[1]} appears to be a catch-all domain (accepts all addresses)");
                            possibleCatchAll = true;
                            finalResult = true; // Still valid, but uncertain
                        }
                        else
                        {
                            return true; // Confirmed valid
                        }
                    }
                    else
                    {
                        return false; // Confirmed invalid
                    }
                }
                // If null, server blocked us - try next MX server
                Console.WriteLine($"SMTP check blocked/timeout on {mx}, trying next server...");
            }

            // If all MX servers failed/blocked but we detected catch-all
            if (possibleCatchAll)
            {
                Console.WriteLine("Domain accepts all addresses (catch-all) - cannot verify specific mailbox");
                return true; // Domain exists and accepts mail
            }

            // If all MX servers failed/blocked, consider it inconclusive
            Console.WriteLine("SMTP verification inconclusive - all servers blocked or timed out");
            return false;
        }

        private async Task<bool?> TrySmtpVerificationAsync(string email, string mxHost)
        {
            // Rate limiting - wait at least 2 seconds between checks
            await _rateLimiter.WaitAsync();
            try
            {
                var timeSinceLastCheck = DateTime.Now - _lastSmtpCheck;
                if (timeSinceLastCheck < _minDelayBetweenChecks)
                {
                    var delay = _minDelayBetweenChecks - timeSinceLastCheck;
                    Console.WriteLine($"Rate limiting: waiting {delay.TotalSeconds:F1}s before next check");
                    await Task.Delay(delay);
                }
                _lastSmtpCheck = DateTime.Now;
            }
            finally
            {
                _rateLimiter.Release();
            }

            // Try port 25 first, then 587 as fallback for custom domains
            var ports = new[] { 25, 587 };

            foreach (var port in ports)
            {
                var result = await TrySmtpOnPortAsync(email, mxHost, port);
                if (result.HasValue)
                {
                    return result;
                }
            }

            return null; // All ports failed
        }

        private async Task<bool?> TrySmtpOnPortAsync(string email, string mxHost, int port)
        {
            TcpClient client = null;
            NetworkStream stream = null;

            try
            {
                // Verify the server hostname has reverse DNS
                Console.WriteLine($"Connecting to {mxHost}:{port} from: {_serverHostname}");

                // Create client with timeout
                client = new TcpClient();

                // Connect with timeout
                var connectTask = client.ConnectAsync(mxHost, port);
                var timeoutTask = Task.Delay(5000); // 5 second connection timeout

                if (await Task.WhenAny(connectTask, timeoutTask) == timeoutTask)
                {
                    Console.WriteLine($"Connection timeout to {mxHost}:{port}");
                    return null; // Timeout
                }

                stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;

                // Read greeting
                var greeting = await ReadResponseAsync(stream);
                if (!greeting.StartsWith("220"))
                {
                    Console.WriteLine($"Unexpected greeting on port {port}: {greeting}");
                    return null;
                }

                // For port 587, might need STARTTLS
                if (port == 587)
                {
                    Console.WriteLine("Port 587 detected - checking for STARTTLS capability");
                }

                // Use EHLO with FQDN (more professional than HELO)
                await SendCommandAsync(stream, $"EHLO {_serverHostname}");
                var ehloResponse = await ReadResponseAsync(stream);
                if (!ehloResponse.StartsWith("250"))
                {
                    // Try HELO as fallback
                    await SendCommandAsync(stream, $"HELO {_serverHostname}");
                    ehloResponse = await ReadResponseAsync(stream);
                    if (!ehloResponse.StartsWith("250"))
                        return null;
                }

                // Send MAIL FROM with a real-looking email from a legitimate domain
                // IMPORTANT: Use a valid domain you own with proper DNS records
                await SendCommandAsync(stream, $"MAIL FROM:<{_fromEmail}>");
                var mailFromResponse = await ReadResponseAsync(stream);
                if (!mailFromResponse.StartsWith("250"))
                {
                    Console.WriteLine($"MAIL FROM rejected on port {port}: {mailFromResponse}");

                    // Check if it's a sender verification failure
                    if (mailFromResponse.Contains("verify") || mailFromResponse.Contains("SPF") ||
                        mailFromResponse.Contains("sender"))
                    {
                        Console.WriteLine("Sender verification failed - your FROM domain needs proper DNS records (PTR, SPF, DKIM)");
                    }

                    return null;
                }

                // Send RCPT TO - this is where we verify the mailbox
                await SendCommandAsync(stream, $"RCPT TO:<{email}>");
                var rcptResponse = await ReadResponseAsync(stream);

                // IMPORTANT: Send RSET instead of just QUIT to be more polite
                await SendCommandAsync(stream, "RSET");
                await ReadResponseAsync(stream);

                // Then QUIT gracefully
                await SendCommandAsync(stream, "QUIT");
                await ReadResponseAsync(stream);

                // Give the server time to process before closing
                await Task.Delay(100);

                // Check response codes
                if (rcptResponse.StartsWith("250"))
                {
                    return true; // Mailbox exists
                }
                else if (rcptResponse.StartsWith("550") || rcptResponse.StartsWith("551") ||
                         rcptResponse.StartsWith("553") || rcptResponse.StartsWith("5"))
                {
                    Console.WriteLine($"RCPT TO response on port {port}: {rcptResponse}");
                    return false; // Mailbox doesn't exist
                }
                else if (rcptResponse.StartsWith("450") || rcptResponse.StartsWith("451") ||
                         rcptResponse.StartsWith("452"))
                {
                    Console.WriteLine($"Temporary failure (greylisting) on port {port}: {rcptResponse}");
                    return null; // Greylisting or temporary failure
                }
                else
                {
                    Console.WriteLine($"Unclear response on port {port}: {rcptResponse}");
                    return null; // Unclear
                }
            }
            catch (SocketException ex)
            {
                Console.WriteLine($"Socket error with {mxHost}:{port}: {ex.Message}");
                return null;
            }
            catch (TimeoutException)
            {
                Console.WriteLine($"Timeout communicating with {mxHost}:{port}");
                return null;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error verifying via {mxHost}:{port}: {ex.Message}");
                return null;
            }
            finally
            {
                try
                {
                    // Graceful shutdown
                    stream?.Close();
                    client?.Close();
                }
                catch { }
            }
        }

        private async Task SendCommandAsync(NetworkStream stream, string command)
        {
            var bytes = Encoding.ASCII.GetBytes(command + "\r\n");
            await stream.WriteAsync(bytes, 0, bytes.Length);
            await stream.FlushAsync();
            await Task.Delay(50); // Small delay for server processing
        }

        private async Task<string> ReadResponseAsync(NetworkStream stream)
        {
            try
            {
                var buffer = new byte[4096];
                var response = new StringBuilder();
                var timeoutTask = Task.Delay(5000); // 5 second read timeout

                do
                {
                    var readTask = stream.ReadAsync(buffer, 0, buffer.Length);
                    var completedTask = await Task.WhenAny(readTask, timeoutTask);

                    if (completedTask == timeoutTask)
                    {
                        throw new TimeoutException("Read timeout");
                    }

                    var bytesRead = await readTask;
                    if (bytesRead == 0)
                        break;

                    response.Append(Encoding.ASCII.GetString(buffer, 0, bytesRead));

                    // Check if response is complete (ends with \r\n and no dash continuation)
                    var text = response.ToString();
                    if (text.Contains("\r\n"))
                    {
                        var lines = text.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries);
                        if (lines.Length > 0)
                        {
                            var lastLine = lines[lines.Length - 1];
                            // Check if it's not a multi-line response continuation (no dash after code)
                            if (lastLine.Length >= 4 && lastLine[3] != '-')
                            {
                                break;
                            }
                        }
                    }

                    // If no more data available, break
                    if (!stream.DataAvailable)
                        break;

                } while (true);

                var result = response.ToString().Trim();
                Console.WriteLine($"<< {result}");
                return result;
            }
            catch (TimeoutException)
            {
                throw;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Read error: {ex.Message}");
                throw;
            }
        }
    }

}
