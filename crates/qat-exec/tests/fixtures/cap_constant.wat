;; qat-exec tool guest: calls the gated `qat:cap.constant` capability and
;; returns whatever the host returned (0x5154 when authorized, negative deny
;; code otherwise).
(module
  (import "qat:cap" "constant" (func $constant (result i32)))
  (func (export "run") (result i64)
    (i64.extend_i32_s (call $constant))
  )
)
