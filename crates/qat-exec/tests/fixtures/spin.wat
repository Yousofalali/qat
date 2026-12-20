;; Tight infinite loop: used to exercise the fuel and epoch-deadline limits.
(module
  (func (export "run") (result i64)
    (loop $spin
      (br $spin)
    )
    (unreachable)
  )
)
