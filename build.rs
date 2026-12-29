//! A rule without its source and the day somebody read it does not build.

use std::path::Path;
use std::{env, fs};

use toml::{Table, Value};

fn main() {
    println!("cargo::rerun-if-changed=rules");
    let folder = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let mut wrong = Vec::new();
    check_folder(&Path::new(&folder).join("rules"), &mut wrong);
    for rule in wrong {
        println!("cargo::error={rule}");
    }
}

fn check_folder(folder: &Path, wrong: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(folder) else {
        wrong.push(format!("there is no folder {}", folder.display()));
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.is_dir() {
            check_folder(&path, wrong);
        } else if path.extension().is_some_and(|ending| ending == "toml") {
            let name = path.display();
            match fs::read_to_string(&path).map(|text| text.parse::<Table>()) {
                Ok(Ok(file)) => check(&file, &name.to_string(), wrong),
                Ok(Err(error)) => wrong.push(format!("{name}: {}", error.message())),
                Err(error) => wrong.push(format!("{name}: {error}")),
            }
        }
    }
}

/// Each entry of a list of tables is a rule, and a rule can hold others. The lines of a fix are not.
fn check(table: &Table, name: &str, wrong: &mut Vec<String>) {
    for (key, value) in table.iter().filter(|(key, _)| *key != "lines") {
        let rules = value.as_array().into_iter().flatten();
        for (at, rule) in rules.filter_map(Value::as_table).enumerate() {
            let name = format!("{name}: {key} {}", at + 1);
            let source = rule.get("source").and_then(Value::as_str);
            if !source.is_some_and(|source| source.starts_with("https://")) {
                wrong.push(format!("{name} has no source"));
            }
            let read = rule.get("read").and_then(Value::as_datetime);
            if read.is_none_or(|read| read.date.is_none()) {
                wrong.push(format!("{name} has no day of reading"));
            }
            check(rule, &name, wrong);
        }
    }
}
