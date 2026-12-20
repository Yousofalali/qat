;; Byte-for-byte different module with the same behaviour as cap_constant.wat
;; (an extra exported memory). Used to prove the certificate's request_hash
;; binds the module SHA-256: a certificate minted for cap_constant.wat must not
;; authorize this module.
(module
  (import "qat:cap" "constant" (func $constant (result i32)))
  (memory (export "memory") 1)
  (func (export "run") (result i64)
    (i64.extend_i32_s (call $constant))
  )
)
