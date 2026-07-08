//! Core data models for shell script analysis.

use serde::{Deserialize, Serialize};

/// Kinds of tokens produced by the shell tokenizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    /// A bare word (command or argument).
    Word,
    /// Single-quoted string (no expansion).
    SingleQuote,
    /// Double-quoted string (expansion allowed).
    DoubleQuote,
    /// `$'...'` ANSI-C quoted string.
    AnsiCString,
    /// A variable reference: `$var` or `${var}`.
    Variable,
    /// Command substitution: `$(...)` or backticks.
    CommandSub,
    /// Process substitution: `<(...)` or `>(...)`.
    ProcessSub,
    /// Shell operator: `|`, `||`, `&&`, `;`, `>`, etc.
    Operator,
    /// A comment line.
    Comment,
    /// A heredoc body.
    Heredoc,
    /// Newline.
    Newline,
    /// Whitespace.
    Whitespace,
}

/// A single token from the shell tokenizer.
#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub value: String,
    pub line: usize,
    pub col: usize,
}

/// Obfuscation techniques the analyzer can detect.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObfuscationTechnique {
    /// Base64-encoded payload (e.g. `echo "..." | base64 -d`).
    Base64Encoding,
    /// Hex escape sequences (`\x41`).
    HexEncoding,
    /// Octal escape sequences (`\101`).
    OctalEncoding,
    /// `eval` wrapping, possibly nested.
    EvalWrapping,
    /// Indirect variable substitution (`a='cmd'; $a`).
    VariableSubstitution,
    /// Command substitution `$(...)` or backticks.
    CommandSubstitution,
    /// Heredoc used to embed payloads.
    HeredocPayload,
    /// `printf` with escape sequences.
    PrintfEscape,
    /// String concatenation to hide commands.
    StringConcatenation,
    /// `curl ... | bash` / `wget ... | sh` download-and-execute.
    CurlPipeBash,
    /// Reversed strings (`rev`).
    ReverseString,
    /// ROT13 (`tr` rotation).
    Rot13,
    /// Backtick command substitution.
    BacktickSubstitution,
    /// ANSI-C quoting `$'\x41'` to encode bytes.
    AnsiCQuoting,
    /// `$((...))` arithmetic used for char codes.
    ArithmeticExpansion,
    /// Environment variable indirection (`${!var}`).
    IndirectExpansion,
}

impl ObfuscationTechnique {
    /// Human-readable description of the technique.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Base64Encoding => {
                "Base64-encoded payload hides the real commands from casual inspection."
            }
            Self::HexEncoding => {
                "Hex escape sequences (\\xNN) encode characters to evade detection."
            }
            Self::OctalEncoding => "Octal escape sequences (\\NNN) encode characters.",
            Self::EvalWrapping => {
                "eval executes a dynamically-constructed string, often nested to hide intent."
            }
            Self::VariableSubstitution => {
                "Commands stored in variables and referenced indirectly to obscure meaning."
            }
            Self::CommandSubstitution => {
                "Command substitution $(...) or backticks construct commands at runtime."
            }
            Self::HeredocPayload => {
                "Heredoc embeds a payload that is evaluated or piped to an interpreter."
            }
            Self::PrintfEscape => "printf with escape sequences reconstructs hidden commands.",
            Self::StringConcatenation => {
                "String fragments concatenated to assemble commands piece-by-piece."
            }
            Self::CurlPipeBash => {
                "Download-and-execute pattern pipes a remote script straight into an interpreter."
            }
            Self::ReverseString => "Strings reversed (rev) to hide URLs or commands.",
            Self::Rot13 => "ROT13 rotation used to obscure text.",
            Self::BacktickSubstitution => {
                "Backtick command substitution constructs commands dynamically."
            }
            Self::AnsiCQuoting => "$'...' ANSI-C quoting encodes bytes via escape sequences.",
            Self::ArithmeticExpansion => "$((...)) arithmetic expansion computes character codes.",
            Self::IndirectExpansion => {
                "${!var} indirect expansion references variables by name to hide values."
            }
        }
    }

    /// Severity weight contributed to the risk score (0-25).
    pub fn weight(&self) -> u32 {
        match self {
            Self::CurlPipeBash => 25,
            Self::EvalWrapping => 20,
            Self::Base64Encoding => 15,
            Self::HexEncoding => 12,
            Self::OctalEncoding => 10,
            Self::AnsiCQuoting => 12,
            Self::VariableSubstitution => 10,
            Self::CommandSubstitution => 8,
            Self::BacktickSubstitution => 8,
            Self::HeredocPayload => 12,
            Self::PrintfEscape => 10,
            Self::StringConcatenation => 8,
            Self::ReverseString => 10,
            Self::Rot13 => 8,
            Self::ArithmeticExpansion => 10,
            Self::IndirectExpansion => 10,
        }
    }
}

/// Types of indicators of compromise (IOCs) extracted from a script.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocType {
    Url,
    IpAddress,
    Domain,
    FilePath,
    Command,
    CryptoAddress,
    Email,
}

impl IocType {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Url => "URL",
            Self::IpAddress => "IP Address",
            Self::Domain => "Domain",
            Self::FilePath => "File Path",
            Self::Command => "Command",
            Self::CryptoAddress => "Crypto Address",
            Self::Email => "Email",
        }
    }
}

/// An indicator of compromise found in the script.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ioc {
    #[serde(rename = "type")]
    pub ioc_type: IocType,
    pub value: String,
    /// Surrounding context where the IOC was found.
    pub context: String,
}

/// Risk severity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn from_score(score: u32) -> Self {
        match score {
            0..=15 => Self::Clean,
            16..=35 => Self::Low,
            36..=60 => Self::Medium,
            61..=80 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// A factor contributing to the risk score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    pub description: String,
    pub points: u32,
}

/// The computed risk assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScore {
    pub score: u32,
    pub level: RiskLevel,
    pub factors: Vec<RiskFactor>,
}

/// One layer of deobfuscation (each recursive unwrap/decode step).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobfuscationLayer {
    pub depth: usize,
    pub technique: ObfuscationTechnique,
    /// Short description of what was done.
    pub action: String,
    /// The input snippet that was transformed.
    pub input_snippet: String,
    /// The resulting (partially) deobfuscated snippet.
    pub output_snippet: String,
}

/// Result of recursive deobfuscation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobfuscationResult {
    pub layers: Vec<DeobfuscationLayer>,
    pub deobfuscated: String,
    pub max_depth_reached: bool,
}

/// The full analysis report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub source: String,
    pub line_count: usize,
    pub techniques: Vec<ObfuscationTechnique>,
    pub iocs: Vec<Ioc>,
    pub risk: RiskScore,
    pub deobfuscation: DeobfuscationResult,
    pub beautified: String,
}
