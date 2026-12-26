use std::io;

use foundry_mcp::FoundryMcpServer;

fn main() -> io::Result<()> {
    let server = FoundryMcpServer::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = io::BufWriter::new(stdout.lock());
    server.serve_stdio(&mut reader, &mut writer)
}
