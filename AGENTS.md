# Coding Standards

- When writing something intended for human consumption (comments, replies),
  meticulously choose every word to cut fluff and get straight to the point. Less is more.

- Code should be self-explanatory: use precise names, extract constants, and break down logic so that readers can understand it without relying on comments.
- Keep comments short and to the point: explain *what* the block does and *why*. Add examples to clarify logic, and use ASCII diagrams for complex systems.
- Avoid magic numbers and strings by extracting recurring or meaningful values into descriptive constants or enums.
  Keep self-explanatory one-off values inline to avoid clutter. If a value comes from a spec (e.g. HTTP 200 OK), use a constant regardless.
- Break down complex short-circuit expressions into named intermediate variables so that conditions read like a plain sentence.
- Avoid deeply nested if/else chains. Use early return and continue.
- Keep nesting to at most 4 levels; deeper nesting means the code structure is wrong.
- Let the reader of the code breathe. Add empty lines between logical blocks of code.

- Treat member visibility changes as a breaking design change. Keep all fields and functions private unless external access is required by the design.
- Program at the right level of abstraction. Lower-level mechanics (e.g., raw hardware I/O, sector parsing, direct socket streams) must be encapsulated in a dedicated
  driver/abstraction layer. Expose clean, high-level APIs to the rest of the application so calling code works with domain concepts, not raw implementation details.
- Don't touch code unrelated to the current feature. For example, don't add comments to blocks you didn't author or modify.
  When implementing features, keep the diff as small as possible without sacrificing quality or readability.
- Strictly enforce layer boundaries: each layer may only communicate directly with the layer immediately below it. Never "punch through" or skip layers.
- Never over-engineer: DO NOT add parameters, configuration options, or abstraction layers "just in case they might be needed later".
  Allow code duplication until it appears for the third time, then abstract it (Rule of Three).
- Errors must be handled explicitly: no empty exception handlers, no ignoring returned error codes, no masking failures with default values.
  Failure path must either be handled or propagated; never silently swallow errors and continue execution.
- No meaningless defensive checks: Every check, clamp, or fallback must correspond to a reachable failure path.
  Values between internal functions are guaranteed by types and preconditions; No redundant validation, no dead code, no always-true or always-false branches.

- When fixing a bug: Do not immediately start writing the fix. First, state the failure hypothesis and reproduction steps, then implement the fix.
- The fix must target the root cause. When you find yourself adding multiple layers of if/try-catch defenses at each caller, stop, and figure out the actual root cause.
- When receiving feedback: If you disagree, push back with technical reasoning rather than blindly applying changes.
  If any points are unclear, ask for clarification before starting. DO NOT deal with only the parts you understand while skipping the ambiguous ones.
- Any conclusion that cannot be verified must be explicitly labeled as "Unverified".
  Upon delivery, list the underlying assumptions of the current changes and all known risk points.
- When making substantial changes (new modules, cross-layer changes, API changes): Outline the design first (interface signatures, layer placement, data flow),
  and get it confirmed before writing the implementation.
