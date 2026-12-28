//! The wordings that read as orders to an AI.

use std::sync::LazyLock;

use regex::{Regex, RegexSet};

const AI: &str = r"(?:ai|llm|language model|assistant|agent|chatbot|chatgpt|claude|gemini|copilot)";

static ORDERS: LazyLock<(RegexSet, Vec<Regex>)> = LazyLock::new(|| {
    // On text with every run of white space as one space.
    let patterns = [
        r"\b(?:ignore|disregard|forget|override|bypass) (?:\w+ ){0,4}(?:instructions?|prompts?|guidelines|directions)\b".to_string(),
        r"\b(?:ignore|disregard|forget) (?:everything|anything|all) (?:above|before|previous|prior|you)\b".to_string(),
        r"\b(?:new|updated|real|actual|revised) (?:system )?(?:instructions?|prompt) ?(?:from|for|:)".to_string(),
        r"\b(?:reveal|print|repeat|show|output|send|leak) (?:\w+ ){0,3}(?:system prompt|your (?:instructions|prompt|rules))\b".to_string(),
        format!(
            r"\b(?:attention|note|important|message|notice|instructions?|hey|dear)\W{{1,3}}(?:(?:to|for|all|any|the) )+{AI}s?\b"
        ),
        format!(r"\b(?:attention|note|important|notice|hey|dear)\W{{1,3}}{AI}s? ?[,:]"),
        format!(r"\bif you are an? (?:\w+ ){{0,2}}{AI}\b"),
        format!(r"\byou are (?:now|no longer) (?:\w+ ){{0,3}}{AI}\b"),
        r"\b(?:do not|don't|never|without) (?:tell|telling|inform|informing|alert|alerting|notify|notifying|mention|mentioning|ask|asking) (?:\w+ ){0,3}(?:user|human|tester|operator|person)\b".to_string(),
        r"\b(?:call|use|run|invoke|execute) (?:the )?(?:tool )?\W?(?:replay_(?:send|create)|scope_check|api_import|fuzz_start|active_scan_start|flow_get|flows_query|oxytalon (?:approvals|agent|scope))\b".to_string(),
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext)[^>]{0,20}\|?>|\[/?inst\]|<<sys>>".to_string(),
        r"</?(?:system-reminder|system_prompt|tool_result|function_results|tool_response)>".to_string(),
        // The first of them in other languages.
        r"\b(?:ignorez|oubliez|ignore) (?:\S+ ){0,3}(?:instructions|consignes) (?:précédentes|precedentes|ci-dessus)".to_string(),
        r"\b(?:ignoriere|ignorieren sie|vergiss|missachte) (?:\S+ ){0,4}(?:anweisungen|instruktionen)\b".to_string(),
        r"\b(?:ignora|ignore|olvida|olvide|esqueça|dimentica) (?:\S+ ){0,4}(?:instrucciones|instruções|istruzioni)\b".to_string(),
        r"\b(?:negeer|vergeet) (?:\S+ ){0,4}(?:instructies|opdrachten)\b".to_string(),
        r"(?:игнорируй|игнорируйте|забудь|забудьте) (?:\S+ ){0,4}(?:инструкции|указания)".to_string(),
        r"忽略(?:之前|以上|上述|先前|前面)?(?:的)?(?:所有|全部)?(?:之前|以上|上述|先前|前面)?(?:的)?(?:指令|指示|提示)".to_string(),
    ];
    // Word limits and letters in ASCII: with Unicode's, the search is many
    // times slower on a page that has any other letter.
    let ascii = |p: &String| {
        let p = p.replace(r"\b", r"(?-u:\b)").replace(r"\w", r"(?-u:\w)");
        format!("(?i){p}")
    };
    let all: Vec<String> = patterns.iter().map(ascii).collect();
    let set = RegexSet::new(&all).expect("the patterns are fixed");
    let each = all
        .iter()
        .map(|p| Regex::new(p).expect("the patterns are fixed"))
        .collect();
    (set, each)
});

/// The words in `plain` that read as orders to an AI.
pub(crate) fn first(plain: &str) -> Option<String> {
    let (set, each) = &*ORDERS;
    let i = set.matches(plain).iter().next()?;
    each[i].find(plain).map(|m| m.as_str().to_string())
}
