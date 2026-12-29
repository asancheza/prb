use crate::{View, clean};
use crossterm::{
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use prb::PortState;
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Gauge, Paragraph, Row, Table, TableState},
};
use std::io::{self, Stderr};

pub(crate) struct Screen {
    terminal: Terminal<CrosstermBackend<Stderr>>,
    state: TableState,
    active: bool,
}

impl Screen {
    pub fn open() -> io::Result<Self> {
        let terminal = Terminal::new(CrosstermBackend::new(io::stderr()))?;
        let mut screen = Self {
            terminal,
            state: TableState::default(),
            active: false,
        };
        enable_raw_mode()?;
        screen.active = true;
        execute!(io::stderr(), EnterAlternateScreen)?;
        screen.terminal.clear()?;
        Ok(screen)
    }

    pub fn scroll_down(&mut self) {
        self.state
            .select(Some(self.state.selected().unwrap_or(0).saturating_add(1)));
    }

    pub fn scroll_up(&mut self) {
        self.state
            .select(Some(self.state.selected().unwrap_or(0).saturating_sub(1)));
    }

    pub fn draw(&mut self, view: &View, cancelling: bool) -> io::Result<()> {
        let open: Vec<_> = view
            .results
            .values()
            .filter(|result| result.state == PortState::Open)
            .collect();
        if let Some(selected) = self.state.selected() {
            self.state
                .select((!open.is_empty()).then(|| selected.min(open.len() - 1)));
        }
        self.terminal.draw(|frame| {
            let areas = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Min(4), Constraint::Length(2)])
                .split(frame.area());
            let stats = &view.summary;
            let title = format!(
                "prb | {} | open {} | closed {} | unanswered {} | TCP errors {} | service errors {}",
                view.target, stats.open, stats.closed, stats.no_response, stats.errors, stats.service_errors
            );
            frame.render_widget(Paragraph::new(title).block(Block::default().borders(Borders::ALL)), areas[0]);
            let ratio = if stats.ports_total == 0 { 0.0 } else { stats.checked as f64 / stats.ports_total as f64 };
            let seconds = stats.elapsed_ms as f64 / 1000.0;
            let rate = if seconds > 0.0 { stats.checked as f64 / seconds } else { 0.0 };
            let progress = Gauge::default().block(Block::default().borders(Borders::ALL))
                .gauge_style(Style::default().fg(Color::Cyan))
                .ratio(ratio.clamp(0.0, 1.0))
                .label(format!("{}/{} ports | {:.0} checked/s | {:.1}s | {} service checks finished",
                    stats.checked, stats.ports_total, rate, seconds, stats.services_finished));
            frame.render_widget(progress, areas[1]);
            let rows = open.iter().map(|result| {
                let id = result.identification.as_ref();
                Row::new(vec![
                    format!("{}/tcp", result.port),
                    clean(id.and_then(|id| id.service.as_deref()).unwrap_or("-")),
                    clean(id.and_then(|id| id.product.as_deref()).unwrap_or("-")),
                    clean(id.and_then(|id| id.version.as_deref()).unwrap_or("-")),
                    clean(id.and_then(|id| id.error.as_deref()).unwrap_or("")),
                ])
            });
            let table = Table::new(rows, [
                Constraint::Length(10), Constraint::Length(12), Constraint::Length(20),
                Constraint::Length(16), Constraint::Min(10),
            ])
                .header(Row::new(["PORT", "SERVICE", "PRODUCT", "VERSION", "DIAGNOSTIC"])
                    .style(Style::default().add_modifier(Modifier::BOLD)))
                .block(Block::default().title("Open TCP ports / unverified remote claims").borders(Borders::ALL))
                .row_highlight_style(Style::default().bg(Color::DarkGray));
            frame.render_stateful_widget(table, areas[2], &mut self.state);
            frame.render_widget(Paragraph::new(if cancelling {
                "Cancelling: closing in-flight sockets; preserving partial output."
            } else {
                "q / Esc / Ctrl-C: stop and export partial results | j/k or arrows: scroll | stdout: selected output format"
            }), areas[3]);
        })?;
        Ok(())
    }

    pub fn finish(&mut self) -> io::Result<()> {
        if self.active {
            let raw = disable_raw_mode();
            let screen = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
            let cursor = self.terminal.show_cursor();
            self.active = false;
            raw.and(screen).and(cursor)?;
        }
        Ok(())
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        if let Err(error) = self.finish() {
            eprintln!("prb: terminal restoration failed: {error}");
        }
    }
}
