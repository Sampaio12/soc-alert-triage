; socfast.asm — optional native fast core for soc-alert-triage.
;
; A small, self-contained NASM x86-64 module (System V AMD64 ABI,
; position-independent, no libc calls, no external symbols). It is
; assembled to an ELF object and linked into a shared library
; (libsocfast.so) that the Python package loads with ctypes when
; present. Everything here has an identical pure-Python reference
; implementation in soc_triage/fastcore.py, so the tool works exactly
; the same when the .so is absent — the native code is a speedup,
; never a requirement.
;
; Exports:
;   uint64_t fnv1a_64(const uint8_t *buf, uint64_t len);
;       FNV-1a 64-bit hash. Offset basis 0xcbf29ce484222325, prime
;       0x100000001b3. Empty input hashes to the offset basis.
;       Caller contract: buf must be readable for len bytes when
;       len > 0 (NULL is fine when len == 0).
;
;   int64_t indicator_match(const uint8_t *buf, uint64_t buflen,
;                           const uint8_t *pat, uint64_t patlen);
;       First-match byte-pattern scan. Returns the byte offset of the
;       first occurrence of pat in buf, or -1 when not found. An empty
;       pattern matches at offset 0; a pattern longer than the buffer
;       never matches. Never reads past the end of either buffer.
;
;   int ct_equal(const uint8_t *a, const uint8_t *b, uint64_t len);
;       Fixed-length compare for hash/digest verification. Returns 1
;       when the two buffers are byte-identical, 0 otherwise. It
;       always scans all len bytes — there is no early exit on the
;       first mismatch, so the runtime does not leak where two
;       digests first differ. (Callers must compare equal-length
;       buffers; a length mismatch is a mismatch by definition.)
;
;   int socfast_version(void);
;       Returns the ABI version of this module (currently 1). The
;       Python wrapper checks it after loading, to fail loudly on a
;       stale .so instead of calling into an unknown layout.
;
; Build:
;   nasm -f elf64 asm/socfast.asm -o build/socfast.o
;   gcc -shared build/socfast.o -o soc_triage/libsocfast.so
;   (or just run ./build_asm.sh / make asm)
;
; Author: Marcelo Sampaio (@Sampaio12) — soc-alert-triage.
; License: MIT.

        default rel                 ; all addressing RIP-relative (PIC)
        section .text

        global  fnv1a_64
        global  indicator_match
        global  ct_equal
        global  socfast_version

; ------------------------------------------------------------------
; uint64_t fnv1a_64(const uint8_t *buf, uint64_t len)
;   rdi = buf, rsi = len  ->  rax = hash
; Clobbers: rax, rcx, rdx, r8. Preserves the callee-saved registers.
; ------------------------------------------------------------------
fnv1a_64:
        mov     rax, 0xcbf29ce484222325  ; FNV offset basis (64-bit)
        test    rsi, rsi
        jz      .done                   ; empty input -> offset basis
        mov     rcx, rsi                ; rcx = bytes remaining
        mov     rdx, 0x100000001b3       ; FNV prime (64-bit)
.loop:
        movzx   r8, byte [rdi]          ; next byte, zero-extended
        xor     rax, r8                 ; hash ^= byte
        imul    rax, rdx                ; hash *= prime (low 64 bits;
                                        ; imul low half == unsigned mul)
        inc     rdi
        dec     rcx
        jnz     .loop
.done:
        ret

; ------------------------------------------------------------------
; int64_t indicator_match(const uint8_t *buf, uint64_t buflen,
;                         const uint8_t *pat, uint64_t patlen)
;   rdi = buf, rsi = buflen, rdx = pat, rcx = patlen  ->  rax = index | -1
; Clobbers: rax, r8-r11. The last legal start index is
; buflen - patlen, so buf[i + j] with j < patlen never exceeds
; buf[buflen - 1]: no read ever runs past the end of either buffer.
; ------------------------------------------------------------------
indicator_match:
        test    rcx, rcx
        jz      .empty_pattern          ; empty pattern matches at 0
        cmp     rcx, rsi
        ja      .not_found              ; pattern longer than buffer
        mov     rax, rsi
        sub     rax, rcx                ; rax = last start index
        xor     r8, r8                  ; r8 = i (start index)
.outer:
        lea     r9, [rdi + r8]          ; r9 = buf + i
        xor     r10, r10                ; r10 = j (pattern index)
.inner:
        mov     r11b, byte [r9 + r10]   ; buf[i + j]
        cmp     r11b, byte [rdx + r10]  ; pat[j]
        jne     .next                   ; mismatch -> try next start
        inc     r10
        cmp     r10, rcx
        jb      .inner                  ; more pattern bytes to check
        mov     rax, r8                 ; full match at i
        ret
.next:
        inc     r8
        cmp     r8, rax
        jbe     .outer                  ; i <= last start index
.not_found:
        mov     rax, -1
        ret
.empty_pattern:
        xor     eax, eax                ; match at offset 0
        ret

; ------------------------------------------------------------------
; int ct_equal(const uint8_t *a, const uint8_t *b, uint64_t len)
;   rdi = a, rsi = b, rdx = len  ->  eax = 1 if equal, else 0
; Clobbers: rax, rcx, r8. Accumulates the XOR of every byte pair
; into al and only tests it after the loop, so the loop always runs
; len iterations regardless of where (or whether) bytes differ.
; ------------------------------------------------------------------
ct_equal:
        xor     eax, eax                ; al = accumulated difference
        test    rdx, rdx
        jz      .done                   ; zero-length buffers are equal
        xor     rcx, rcx                ; rcx = index
.loop:
        mov     r8b, byte [rdi + rcx]
        xor     r8b, byte [rsi + rcx]
        or      al, r8b                 ; fold this byte's difference in
        inc     rcx
        cmp     rcx, rdx
        jb      .loop
.done:
        test    al, al                  ; al == 0  <=>  all bytes equal
        setz    al                      ; al = 1 if equal, else 0
        movzx   eax, al
        ret

; ------------------------------------------------------------------
; int socfast_version(void)  ->  eax = 1
; ------------------------------------------------------------------
socfast_version:
        mov     eax, 1
        ret

; Mark the stack non-executable (avoids a linker warning and keeps
; the .so from requesting an executable stack).
        section .note.GNU-stack noalloc noexec nowrite progbits
