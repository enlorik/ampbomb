use regex::Regex;

pub fn is_valid_token(value: &str) -> bool {
    let re = Regex::new(r"^a{1,50}$").unwrap();
    re.is_match(value)
}
