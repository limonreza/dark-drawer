#![forbid(unsafe_code)]

//! Terminal input for the CLI. Secrets are only ever read interactively
//! (hidden on a terminal via `rpassword`) or from piped stdin in scripted
//! runs; they are never accepted as command-line arguments.

use std::io::{self, BufRead, IsTerminal, Write};

#[cfg(unix)]
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::io::Read;

use zeroize::Zeroizing;

#[cfg(unix)]
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};

#[cfg(unix)]
struct HiddenTerminal {
    file: File,
    original: Option<Termios>,
}

#[cfg(unix)]
impl HiddenTerminal {
    fn enter() -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| "failed to open the terminal".to_string())?;
        let original =
            tcgetattr(&file).map_err(|_| "failed to read terminal settings".to_string())?;
        let mut hidden = original.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG);
        hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
        hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(&file, OptionalActions::Now, &hidden)
            .map_err(|_| "failed to disable terminal echo".to_string())?;
        Ok(Self {
            file,
            original: Some(original),
        })
    }

    fn restore(&mut self) {
        if let Some(original) = self.original.take() {
            let _ = tcsetattr(&self.file, OptionalActions::Now, &original);
        }
    }

    fn write_prompt(&mut self, prompt: &str) -> Result<(), String> {
        let mut file = &self.file;
        file.write_all(prompt.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|_| "failed to write prompt".to_string())
    }

    fn write_newline(&mut self) -> Result<(), String> {
        let mut file = &self.file;
        file.write_all(b"\n")
            .and_then(|()| file.flush())
            .map_err(|_| "failed to write prompt terminator".to_string())
    }
}

#[cfg(unix)]
impl Read for HiddenTerminal {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(slot) = buf.first_mut() else {
            return Ok(0);
        };
        let mut byte = [0u8; 1];
        let read = (&self.file).read(&mut byte)?;
        if read == 0 {
            return Ok(0);
        }
        // rpassword handles Ctrl-C by restoring its own idea of the terminal
        // and raising SIGINT. Restore the caller's settings before handing the
        // byte back so a signal termination cannot leave echo disabled.
        if byte[0] == 0x03 {
            self.restore();
        }
        *slot = byte[0];
        Ok(1)
    }
}

#[cfg(unix)]
impl Drop for HiddenTerminal {
    fn drop(&mut self) {
        self.restore();
    }
}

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
            read_terminal_secret(prompt)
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

#[cfg(unix)]
fn read_terminal_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    let mut terminal = HiddenTerminal::enter()?;
    terminal.write_prompt(prompt)?;
    let config = rpassword::ConfigBuilder::new()
        .input_reader(&mut terminal)
        .output_discard()
        .build();
    let value = rpassword::read_password_with_config(config)
        .map_err(|_| "failed to read a secret from the terminal".to_string())?;
    terminal.write_newline()?;
    Ok(Zeroizing::new(value))
}

#[cfg(not(unix))]
fn read_terminal_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    let value = rpassword::prompt_password(prompt)
        .map_err(|_| "failed to read a secret from the terminal".to_string())?;
    Ok(Zeroizing::new(value))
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
