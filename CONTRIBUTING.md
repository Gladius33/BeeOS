# Contributing

Use a dedicated branch and open a PR against main. Explain the change, threat model, tests actually run, and remaining limitations. Do not bypass branch protections or weaken tests to make CI green. New privileged code should be Rust where feasible; justify and document unsafe code, assembly, and external dependencies. No imported Linux/NT/XNU kernel code. Keep the roadmap and change log current. English documentation is preferred; French summaries are welcome.
