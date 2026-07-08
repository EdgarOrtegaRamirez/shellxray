//! ShellXray CLI — Deobfuscate and analyze shell/bash scripts for security.

use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use shellxray::{analyze_named, beautifier, deobfuscator, detector, extractor, report};

#[derive(Parser)]
#[command(
    name = "shellxray",
    version,
    about = "Deobfuscate and analyze shell/bash scripts for security",
    long_about = "ShellXray detects obfuscation techniques (base64, hex, eval wrapping, \
                  variable substitution), unwraps eval layers recursively, decodes payloads, \
                  extracts indicators of compromise (URLs, IPs, commands), scores risk, and \
                  beautifies shell scripts — all without executing anything."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Full analysis: detect techniques, deobfuscate, extract IOCs, score risk.
    Analyze {
        /// Input file (use - for stdin).
        #[arg(default_value = "-")]
        input: String,
        /// Output format: text, json, markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Write output to file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Deobfuscate only — output the cleaned script.
    Deobfuscate {
        #[arg(default_value = "-")]
        input: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Detect obfuscation techniques only.
    Detect {
        #[arg(default_value = "-")]
        input: String,
        #[arg(short, long, default_value = "text")]
        format: String,
    },
    /// Extract indicators of compromise only.
    Extract {
        #[arg(default_value = "-")]
        input: String,
        #[arg(short, long, default_value = "text")]
        format: String,
    },
    /// Beautify/format a shell script.
    Beautify {
        #[arg(default_value = "-")]
        input: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate a full report (alias for analyze).
    Report {
        #[arg(default_value = "-")]
        input: String,
        #[arg(short, long, default_value = "markdown")]
        format: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Analyze {
            input,
            format,
            output,
        } => {
            let source = read_input(&input)?;
            let report = analyze_named(&source, &input_label(&input));
            let rendered = render_report(&report, &format)?;
            write_output(&rendered, output)?;
        }
        Commands::Deobfuscate { input, output } => {
            let source = read_input(&input)?;
            let result = deobfuscator::deobfuscate(&source);
            write_output(&result.deobfuscated, output)?;
        }
        Commands::Detect { input, format } => {
            let source = read_input(&input)?;
            let techniques = detector::detect(&source);
            let rendered = render_techniques(&techniques, &format)?;
            println!("{rendered}");
        }
        Commands::Extract { input, format } => {
            let source = read_input(&input)?;
            let iocs = extractor::extract(&source);
            let rendered = render_iocs(&iocs, &format)?;
            println!("{rendered}");
        }
        Commands::Beautify { input, output } => {
            let source = read_input(&input)?;
            let beautified = beautifier::beautify(&source);
            write_output(&beautified, output)?;
        }
        Commands::Report {
            input,
            format,
            output,
        } => {
            let source = read_input(&input)?;
            let report = analyze_named(&source, &input_label(&input));
            let rendered = render_report(&report, &format)?;
            write_output(&rendered, output)?;
        }
    }
    Ok(())
}

fn read_input(input: &str) -> Result<String, String> {
    if input == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        std::fs::read_to_string(input).map_err(|e| format!("failed to read {input}: {e}"))
    }
}

fn input_label(input: &str) -> String {
    if input == "-" {
        "<stdin>".to_string()
    } else {
        input.to_string()
    }
}

fn write_output(content: &str, output: Option<PathBuf>) -> Result<(), String> {
    match output {
        Some(path) => {
            std::fs::write(&path, content)
                .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        }
        None => {
            print!("{content}");
            use std::io::Write;
            io::stdout()
                .flush()
                .map_err(|e| format!("failed to flush stdout: {e}"))?;
        }
    }
    Ok(())
}

fn render_report(
    report: &shellxray::model::AnalysisReport,
    format: &str,
) -> Result<String, String> {
    match format {
        "text" => Ok(report::to_text(report)),
        "json" => Ok(report::to_json(report)),
        "markdown" | "md" => Ok(report::to_markdown(report)),
        _ => Err(format!(
            "unknown format: {format} (use text, json, or markdown)"
        )),
    }
}

fn render_techniques(
    techniques: &[shellxray::model::ObfuscationTechnique],
    format: &str,
) -> Result<String, String> {
    match format {
        "text" => {
            if techniques.is_empty() {
                Ok("No obfuscation techniques detected.".to_string())
            } else {
                let mut out = String::from("Detected obfuscation techniques:\n");
                for t in techniques {
                    out.push_str(&format!("  • {:?} — {}\n", t, t.description()));
                }
                Ok(out)
            }
        }
        "json" => serde_json::to_string_pretty(techniques).map_err(|e| format!("json error: {e}")),
        _ => Err(format!("unknown format: {format} (use text or json)")),
    }
}

fn render_iocs(iocs: &[shellxray::model::Ioc], format: &str) -> Result<String, String> {
    match format {
        "text" => {
            if iocs.is_empty() {
                Ok("No indicators of compromise found.".to_string())
            } else {
                let mut out = format!("Indicators of compromise ({}):\n", iocs.len());
                for ioc in iocs {
                    out.push_str(&format!("  {:<14} {}\n", ioc.ioc_type.label(), ioc.value));
                }
                Ok(out)
            }
        }
        "json" => serde_json::to_string_pretty(iocs).map_err(|e| format!("json error: {e}")),
        _ => Err(format!("unknown format: {format} (use text or json)")),
    }
}
