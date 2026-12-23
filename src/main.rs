//! OpenWallet - OpenCode-style multi-chain wallet TUI.
mod app;
mod chaininfo;
mod crypto;
mod i18n;
mod models;
mod ui;
mod tx;
mod tx_extra;
mod vanity;
mod vault;

use crossterm::cursor;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io;
use std::time::Duration;

fn main() -> io::Result<()> {
    let mut stdout = io::stdout();
    enable_raw_mode()?;
    if let Err(e) = execute!(stdout, EnterAlternateScreen, event::EnableMouseCapture, EnableBracketedPaste) {
        let _ = disable_raw_mode();
        return Err(e);
    }
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen, event::DisableMouseCapture, DisableBracketedPaste, cursor::Show);
            return Err(e);
        }
    };

    // Panic hook: kembalikan terminal ke keadaan normal sebelum pesan panic.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, event::DisableMouseCapture, DisableBracketedPaste, cursor::Show);
        default_hook(info);
    }));

    let mut app = app::App::new();
    let result = run(&mut terminal, &mut app);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen, event::DisableMouseCapture, DisableBracketedPaste, cursor::Show);
    let _ = terminal.show_cursor();
    result
}

fn run<B: ratatui::backend::Backend>(terminal: &mut Terminal<B>, app: &mut app::App) -> io::Result<()> {
    loop {
        app.on_tick();
        terminal.draw(|f| app.render(f, f.area()))?;
        if event::poll(Duration::from_millis(120))? {
            match event::read()? {
                Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => app.on_key(key),
                Event::Mouse(m) => app.on_mouse(m),
                Event::Paste(text) => app.on_paste(&text),
                _ => {}
            }
        }
        if app.quit {
            return Ok(());
        }
    }
}
