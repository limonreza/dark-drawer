#![forbid(unsafe_code)]

//! Terminal input for the CLI. Secrets are only ever read interactively
//! (hidden on a terminal via `rpassword`) or from piped stdin in scripted
//! runs; they are never accepted as command-line arguments.

use std::io::{self, BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

pub struct Prompter {
    stdin_is_terminal: bool,
}

impl Prompter {
    pub fn new() -> Self {
        Self {
            stdin_is_terminal: io::stdin().is_terminal(),
        }
    }

    /// Read a secret without echoing it on a terminal.
    pub fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, String> {
        if self.stdin_is_terminal {
            let value = rpassword::prompt_password(prompt)
                .map_err(|_| "failed to read a secret from the terminal".to_string())?;
            Ok(Zeroizing::new(value))
        } else {
            let mut stderr = io::stderr().lock();
            stderr
                .write_all(prompt.as_bytes())
                .and_then(|()| stderr.flush())
                .map_err(|_| "failed to write prompt".to_string())?;
            let mut line = Zeroizing::new(String::new());
            let mut stdin = io::stdin().lock();
            let read = stdin
                .read_line(&mut line)
                .map_err(|_| "failed to read a secret from stdin".to_string())?;
            if read == 0 {
                return Err("unexpected end of input while reading a secret".to_string());
            }
            Ok(Zeroizing::new(trim_line(&line)))
        }
    }

    /// Read a non-secret line.
    pub fn line(&mut self, prompt: &str) -> Result<String, String> {
        let mut stderr = io::stderr().lock();
        stderr
            .write_all(prompt.as_bytes())
            .and_then(|()| stderr.flush())
            .map_err(|_| "failed to write prompt".to_string())?;
        let mut line = String::new();
        let read = io::stdin()
            .read_line(&mut line)
            .map_err(|_| "failed to read from stdin".to_string())?;
        if read == 0 {
            return Err("unexpected end of input".to_string());
        }
        Ok(trim_line(&line))
    }
}

impl Default for Prompter {
    fn default() -> Self {
        Self::new()
    }
}

fn trim_line(line: &str) -> String {
    line.trim_end_matches(['\r', '\n']).to_string()
}

/// Print the recovery mnemonic once and require confirmation of three words.
/// The mnemonic is written to stdout (the caller's user-facing terminal) and
/// never to logs.
pub fn confirm_mnemonic(prompter: &mut Prompter, mnemonic: &str) -> bool {
    let mut stdout = io::stdout().lock();
    if writeln!(
        stdout,
        "Recovery key (write this down now; it will not be shown again):"
    )
    .and_then(|()| writeln!(stdout, "recovery_key: {mnemonic}"))
    .and_then(|()| stdout.flush())
    .is_err()
    {
        return false;
    }

    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if words.len() != 24 {
        return false;
    }
    for index in [2usize, 11, 20] {
        let prompt = format!("Confirm word {} of 24: ", index + 1);
        let Ok(value) = prompter.secret(&prompt) else {
            return false;
        };
        if value.as_str() != words[index] {
            return false;
        }
    }
    true
}
