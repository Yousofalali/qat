;; qat-exec tool guest: calls the gated `qat:cap.now` capability and returns
;; the host's run-start Unix time in seconds (or a negative deny code).
(module
  (import "qat:cap" "now" (func $now (result i64)))
  (func (export "run") (result i64)
    (call $now)
  )
)
