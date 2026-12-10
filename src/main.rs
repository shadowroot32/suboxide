mod logger;
mod passive;
mod resolve;
mod runner;
mod sources;
mod subscraping;

use runner::options::parse_options;
use runner::Runner;

#[tokio::main]
async fn main() {
    let options = match parse_options() {
        Ok(opts) => opts,
        Err(e) => logger::fatal(&format!("Program exiting: {e}")),
    };
    let runner = match Runner::new(options) {
        Ok(r) => r,
        Err(e) => logger::fatal(&format!("Could not create runner: {e}")),
    };
    if let Err(e) = runner.run_enumeration().await {
        logger::fatal(&format!("Could not run enumeration: {e}"));
    }
}
