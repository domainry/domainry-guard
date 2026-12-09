#[tokio::main]
async fn main() {
    if let Err(error) = praxis_llm_guard::run().await {
        eprintln!("Praxis LLM Guard stopped: {error:#}");
        std::process::exit(1);
    }
}
