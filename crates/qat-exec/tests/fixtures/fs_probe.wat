;; A WASI preview1 command that tries to open a filesystem path through
;; path_open(fd=3, ...). With no preopened directories there is no fd 3, so
;; the call must fail with WASI EBADF (8), which this guest returns via
;; proc_exit. If the sandbox leaked a preopen, the exit code would be 0.
(module
  (import "wasi_snapshot_preview1" "path_open"
    (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit"
    (func $proc_exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "/etc/passwd")
  (func (export "_start")
    (local $errno i32)
    (local.set $errno
      (call $path_open
        (i32.const 3)        ;; fd: no preopen exists at fd 3
        (i32.const 0)        ;; dirflags
        (i32.const 64)       ;; path pointer
        (i32.const 11)       ;; path length of "/etc/passwd"
        (i32.const 0)        ;; oflags
        (i64.const 2)        ;; fs_rights_base: FD_READ
        (i64.const 0)        ;; fs_rights_inheriting
        (i32.const 0)        ;; fdflags
        (i32.const 128)))    ;; opened_fd out-pointer
    (call $proc_exit (local.get $errno))
  )
)
