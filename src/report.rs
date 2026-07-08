//! Report generation — text, JSON, and markdown output formats.

use crate::model::{AnalysisReport, IocType, RiskLevel};

/// Render a report as plain text.
pub fn to_text(report: &AnalysisReport) -> String {
    let mut out = String::new();
    let sep = "═".repeat(60);

    out.push_str(&sep);
    out.push('\n');
    out.push_str("  ShellXray — Shell Script Analysis Report\n");
    out.push_str(&sep);
    out.push('\n');
    out.push('\n');

    out.push_str(&format!("Source:      {}\n", report.source));
    out.push_str(&format!("Lines:       {}\n", report.line_count));
    out.push('\n');

    // Risk.
    out.push_str(&format!(
        "Risk Score:  {}/100  [{}]\n",
        report.risk.score,
        report.risk.level.label()
    ));
    out.push('\n');

    if !report.risk.factors.is_empty() {
        out.push_str("Risk Factors:\n");
        for f in &report.risk.factors {
            out.push_str(&format!("  +{:>3}  {}\n", f.points, f.description));
        }
        out.push('\n');
    }

    // Techniques.
    if report.techniques.is_empty() {
        out.push_str("Obfuscation Techniques: none detected\n\n");
    } else {
        out.push_str("Obfuscation Techniques:\n");
        for t in &report.techniques {
            out.push_str(&format!(
                "  • {:<22} {}\n",
                format!("{:?}", t).to_lowercase(),
                t.description()
            ));
        }
        out.push('\n');
    }

    // Deobfuscation layers.
    if report.deobfuscation.layers.is_empty() {
        out.push_str("Deobfuscation: no layers unwrapped\n\n");
    } else {
        out.push_str(&format!(
            "Deobfuscation ({} layer(s)):\n",
            report.deobfuscation.layers.len()
        ));
        for layer in &report.deobfuscation.layers {
            out.push_str(&format!(
                "  [{}] {} — {}\n",
                layer.depth,
                layer.action,
                layer.technique_label()
            ));
        }
        out.push('\n');
    }

    // IOCs.
    if report.iocs.is_empty() {
        out.push_str("Indicators of Compromise: none found\n\n");
    } else {
        out.push_str(&format!(
            "Indicators of Compromise ({}):\n",
            report.iocs.len()
        ));
        for ioc in &report.iocs {
            out.push_str(&format!("  {:<14} {}\n", ioc.ioc_type.label(), ioc.value));
        }
        out.push('\n');
    }

    // Deobfuscated output.
    if !report.deobfuscation.deobfuscated.is_empty()
        && report.deobfuscation.deobfuscated != report.beautified
    {
        out.push_str("Deobfuscated Output:\n");
        out.push_str(&sep);
        out.push('\n');
        out.push_str(&report.deobfuscation.deobfuscated);
        out.push('\n');
        out.push_str(&sep);
        out.push('\n');
    }

    out
}

/// Render a report as JSON.
pub fn to_json(report: &AnalysisReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e))
}

/// Render a report as markdown.
pub fn to_markdown(report: &AnalysisReport) -> String {
    let mut out = String::new();
    out.push_str("# ShellXray Analysis Report\n\n");
    out.push_str(&format!("**Source:** `{}`  \n", report.source));
    out.push_str(&format!("**Lines:** {}  \n", report.line_count));
    out.push_str(&format!(
        "**Risk:** {}/100 — **{}**\n\n",
        report.risk.score,
        report.risk.level.label()
    ));

    // Risk badge.
    let badge = match report.risk.level {
        RiskLevel::Clean => "green",
        RiskLevel::Low => "yellow",
        RiskLevel::Medium => "orange",
        RiskLevel::High => "red",
        RiskLevel::Critical => "red",
    };
    out.push_str(&format!(
        "![Risk](https://img.shields.io/badge/risk-{}-{})\n\n",
        report.risk.level.label(),
        badge
    ));

    if !report.risk.factors.is_empty() {
        out.push_str("## Risk Factors\n\n");
        out.push_str("| Points | Description |\n");
        out.push_str("|--------|-------------|\n");
        for f in &report.risk.factors {
            out.push_str(&format!(
                "| +{} | {} |\n",
                f.points,
                escape_md(&f.description)
            ));
        }
        out.push('\n');
    }

    if !report.techniques.is_empty() {
        out.push_str("## Obfuscation Techniques\n\n");
        for t in &report.techniques {
            out.push_str(&format!("- **{:?}** — {}\n", t, t.description()));
        }
        out.push('\n');
    }

    if !report.deobfuscation.layers.is_empty() {
        out.push_str(&format!(
            "## Deobfuscation ({} layers)\n\n",
            report.deobfuscation.layers.len()
        ));
        out.push_str("| Depth | Action | Technique |\n");
        out.push_str("|-------|--------|----------|\n");
        for layer in &report.deobfuscation.layers {
            out.push_str(&format!(
                "| {} | {} | {:?} |\n",
                layer.depth,
                escape_md(&layer.action),
                layer.technique
            ));
        }
        out.push('\n');
    }

    if !report.iocs.is_empty() {
        out.push_str(&format!(
            "## Indicators of Compromise ({})\n\n",
            report.iocs.len()
        ));
        out.push_str("| Type | Value |\n");
        out.push_str("|------|-------|\n");
        for ioc in &report.iocs {
            out.push_str(&format!(
                "| {} | `{}` |\n",
                ioc.ioc_type.label(),
                escape_md(&ioc.value)
            ));
        }
        out.push('\n');
    }

    if !report.deobfuscation.deobfuscated.is_empty() {
        out.push_str("## Deobfuscated Output\n\n");
        out.push_str("```bash\n");
        out.push_str(&report.deobfuscation.deobfuscated);
        out.push_str("\n```\n");
    }

    out
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

// Helper trait for layer display.
trait LayerExt {
    fn technique_label(&self) -> &str;
}

impl LayerExt for crate::model::DeobfuscationLayer {
    fn technique_label(&self) -> &str {
        match self.technique {
            crate::model::ObfuscationTechnique::Base64Encoding => "base64",
            crate::model::ObfuscationTechnique::HexEncoding => "hex",
            crate::model::ObfuscationTechnique::OctalEncoding => "octal",
            crate::model::ObfuscationTechnique::EvalWrapping => "eval",
            crate::model::ObfuscationTechnique::VariableSubstitution => "var-subst",
            crate::model::ObfuscationTechnique::CommandSubstitution => "cmd-subst",
            crate::model::ObfuscationTechnique::HeredocPayload => "heredoc",
            crate::model::ObfuscationTechnique::PrintfEscape => "printf",
            crate::model::ObfuscationTechnique::StringConcatenation => "concat",
            crate::model::ObfuscationTechnique::CurlPipeBash => "curl|bash",
            crate::model::ObfuscationTechnique::ReverseString => "rev",
            crate::model::ObfuscationTechnique::Rot13 => "rot13",
            crate::model::ObfuscationTechnique::BacktickSubstitution => "backtick",
            crate::model::ObfuscationTechnique::AnsiCQuoting => "ansi-c",
            crate::model::ObfuscationTechnique::ArithmeticExpansion => "arith",
            crate::model::ObfuscationTechnique::IndirectExpansion => "indirect",
        }
    }
}

// Re-export IocType to avoid dead-code warning if unused in some configs.
#[allow(unused_imports)]
use IocType as _IocType;
