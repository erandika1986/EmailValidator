using System;
using System.Collections.Generic;
using System.Text;

namespace EmailValidator
{
    public class EmailValidationResult
    {
        public bool IsValid { get; set; }
        public string Email { get; set; }
        public bool SyntaxValid { get; set; }
        public bool DomainExists { get; set; }
        public bool MxRecordExists { get; set; }
        public bool SmtpCheckPassed { get; set; }
        public string Message { get; set; }
        public string[] MxRecords { get; set; }
    }
}
