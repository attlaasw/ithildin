/// Builds a `CustomTool` from an `async fn run(input: String, out: Output)
/// -> RunResult`: `tool!(name, description, input hint, module::run)`.
macro_rules! tool {
    ($name:expr, $description:expr, $placeholder:expr, $run:path) => {
        $crate::custom::CustomTool {
            name: $name,
            description: $description,
            placeholder: $placeholder,
            run: |input, out| Box::pin($run(input, out)),
        }
    };
}
