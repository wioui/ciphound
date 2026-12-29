use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(ciphound::cli::main())
}
