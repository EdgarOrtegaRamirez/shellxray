//! Risk scoring engine.

use crate::decoder::shannon_entropy;
use crate::model::{
    DeobfuscationResult, Ioc, IocType, ObfuscationTechnique, RiskFactor, RiskLevel, RiskScore,
};

/// Compute a risk score (0-100) from detected techniques, IOCs, and
/// deobfuscation depth.
pub fn score(
    techniques: &[ObfuscationTechnique],
    iocs: &[Ioc],
    deob: &DeobfuscationResult,
    source: &str,
) -> RiskScore {
    let mut factors = Vec::new();
    let mut total: u32 = 0;

    // Technique weights.
    for tech in techniques {
        let w = tech.weight();
        factors.push(RiskFactor {
            description: format!("{}: {}", technique_name(tech), tech.description()),
            points: w,
        });
        total += w;
    }

    // Deobfuscation depth.
    let depth = deob.layers.len();
    if depth >= 1 {
        let pts = (depth as u32) * 5;
        factors.push(RiskFactor {
            description: format!("{} deobfuscation layer(s) unwrapped", depth),
            points: pts,
        });
        total += pts;
    }

    // IOC-based scoring.
    let url_count = iocs.iter().filter(|i| i.ioc_type == IocType::Url).count();
    if url_count > 0 {
        let pts = (url_count as u32).min(5) * 5;
        factors.push(RiskFactor {
            description: format!("{} URL(s) found", url_count),
            points: pts,
        });
        total += pts;
    }
    let ip_count = iocs
        .iter()
        .filter(|i| i.ioc_type == IocType::IpAddress)
        .count();
    if ip_count > 0 {
        let pts = (ip_count as u32).min(5) * 4;
        factors.push(RiskFactor {
            description: format!("{} IP address(es) found", ip_count),
            points: pts,
        });
        total += pts;
    }
    let cmd_count = iocs
        .iter()
        .filter(|i| i.ioc_type == IocType::Command)
        .count();
    if cmd_count > 0 {
        let pts = (cmd_count as u32).min(8) * 2;
        factors.push(RiskFactor {
            description: format!("{} suspicious command(s) found", cmd_count),
            points: pts,
        });
        total += pts;
    }

    // High-entropy strings (likely encoded payloads).
    let high_entropy = count_high_entropy_strings(source);
    if high_entropy > 0 {
        let pts = (high_entropy as u32).min(5) * 3;
        factors.push(RiskFactor {
            description: format!("{} high-entropy string(s) detected", high_entropy),
            points: pts,
        });
        total += pts;
    }

    let total = total.min(100);
    let level = RiskLevel::from_score(total);

    RiskScore {
        score: total,
        level,
        factors,
    }
}

fn technique_name(t: &ObfuscationTechnique) -> &'static str {
    match t {
        ObfuscationTechnique::Base64Encoding => "Base64 Encoding",
        ObfuscationTechnique::HexEncoding => "Hex Encoding",
        ObfuscationTechnique::OctalEncoding => "Octal Encoding",
        ObfuscationTechnique::EvalWrapping => "eval Wrapping",
        ObfuscationTechnique::VariableSubstitution => "Variable Substitution",
        ObfuscationTechnique::CommandSubstitution => "Command Substitution",
        ObfuscationTechnique::HeredocPayload => "Heredoc Payload",
        ObfuscationTechnique::PrintfEscape => "printf Escapes",
        ObfuscationTechnique::StringConcatenation => "String Concatenation",
        ObfuscationTechnique::CurlPipeBash => "curl|bash Pattern",
        ObfuscationTechnique::ReverseString => "Reversed Strings",
        ObfuscationTechnique::Rot13 => "ROT13",
        ObfuscationTechnique::BacktickSubstitution => "Backtick Substitution",
        ObfuscationTechnique::AnsiCQuoting => "ANSI-C Quoting",
        ObfuscationTechnique::ArithmeticExpansion => "Arithmetic Expansion",
        ObfuscationTechnique::IndirectExpansion => "Indirect Expansion",
    }
}

fn count_high_entropy_strings(source: &str) -> usize {
    let mut count = 0;
    for token in source.split_whitespace() {
        let t = token.trim_matches(|c: char| {
            c == '\''
                || c == '"'
                || c == '('
                || c == ')'
                || c == ';'
                || c == '$'
                || c == '{'
                || c == '}'
        });
        if t.len() >= 20 {
            let e = shannon_entropy(t);
            if e > 4.5 {
                count += 1;
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DeobfuscationLayer;

    #[test]
    fn test_score_clean() {
        let deob = DeobfuscationResult {
            layers: vec![],
            deobfuscated: "echo hello".to_string(),
            max_depth_reached: false,
        };
        let r = score(&[], &[], &deob, "echo hello");
        assert_eq!(r.score, 0);
        assert_eq!(r.level, RiskLevel::Clean);
    }

    #[test]
    fn test_score_obfuscated() {
        let techs = vec![
            ObfuscationTechnique::EvalWrapping,
            ObfuscationTechnique::Base64Encoding,
        ];
        let deob = DeobfuscationResult {
            layers: vec![DeobfuscationLayer {
                depth: 0,
                technique: ObfuscationTechnique::EvalWrapping,
                action: "test".to_string(),
                input_snippet: "x".to_string(),
                output_snippet: "y".to_string(),
            }],
            deobfuscated: "cat /etc/passwd".to_string(),
            max_depth_reached: false,
        };
        let r = score(&techs, &[], &deob, "eval ...");
        assert!(r.score > 30);
        assert!(matches!(
            r.level,
            RiskLevel::Medium | RiskLevel::High | RiskLevel::Critical
        ));
    }
}
