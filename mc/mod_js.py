"""Stage 5D: Pure AArch64 Machine-Code Tiny JavaScript Evaluator!

ZERO V8, ZERO QuickJS, ZERO SpiderMonkey, ZERO libc!
Executes inline `<script>...</script>` blocks directly in raw AArch64 machine code:
  - `var` / `let` / `const` integer & string variables (32 variable slots)
  - Arithmetic (`+`, `-`, `*`, `/`, `%`), string concatenation (`+`), comparisons (`<`, `<=`, `>`, `>=`, `==`, `!=`)
  - `i++`, `i--`, `i += expr`, `i -= expr`
  - `for (init; cond; step) { ... }`, `while (cond) { ... }`, `if (cond) { ... }`
  - DOM bindings: `document.write(expr)`, `document.title = expr`, `document.body.style.backgroundColor = expr`
  - Bounded step budget (4096 iterations) & graceful skipping of unknown web scripts!
"""

from __future__ import annotations
from .arch64 import (
    X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15,
    X19, X20, X21, X22, X23, X24, X25, X26, X27, STATE, SP, XZR,
    W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15,
    W19, W20, W21, W22, W23, W24, W25, W26, W27, WZR,
)
from .program import Program
from .state import ST_PTR_SCRATCH, ST_PTR_TITLE, ST_TITLE_LEN, ST_PAGE_BG

# JS VM workspace lives in upper BUF_SCRATCH: +0x8000 .. +0xDFFF (24 KB!)
#   +0x8000 .. +0xA7FF (10 KB): 32 variables * 320 bytes each
#       var entry (320 B): +0x00 name[32], +0x20 type(u64: 0=int, 1=str), +0x28 ival(s64), +0x30 sval[272]
#   +0xA800 .. +0xAFFF (2 KB):  VM state & expression eval temps
#   +0xB000 .. +0xDFFF (12 KB): document.write() HTML output buffer!
JS_VARS_BASE   = 0x8000
JS_VAR_SIZE    = 320
JS_VAR_CAP     = 32
JV_NAME        = 0x00
JV_TYPE        = 0x20  # 0=int, 1=str
JV_IVAL        = 0x28
JV_SVAL        = 0x30  # char[272]

JS_VM_STATE    = 0xA800
JVS_CUR        = 0x00  # ptr to current script char
JVS_END        = 0x08  # ptr to script end
JVS_VAR_CNT    = 0x10  # u64
JVS_OUT_LEN    = 0x18  # u64 bytes written by document.write()
JVS_STEPS      = 0x20  # u64 safety step budget remaining
JVS_FUNC_CNT   = 0x28  # u64 defined JS functions
JVS_FRAME_BASE = 0x30  # u64 var_cnt floor for current lexical call frame
JVS_RET_FLAG   = 0x38  # u64 1 when `return` was executed
JVS_RET_VAL    = 0x40  # 304 B Value struct (+0=type, +8=ival, +16=sval[272])
JVS_CALL_DEPTH = 0x180 # u64 active recursion depth (capped at 20 for stack safety)

JS_FUNCS_BASE  = 0xAC00  # 16 functions * 64 bytes (0xAC00..0xAFFF)
JF_SIZE        = 64
JF_CAP         = 16
JF_NAME        = 0x00  # char[24]
JF_P1          = 0x18  # char[16]
JF_P2          = 0x28  # char[16]
JF_BODY        = 0x38  # u64 ptr to '{'

JS_OUT_BASE    = 0xB000
JS_OUT_CAP     = 12000


def emit_js(p: Program) -> None:
    """Emit pure AArch64 machine-code JS evaluator (`js_eval_script`)."""

    k_var        = p.cstr("var")
    k_let        = p.cstr("let")
    k_const      = p.cstr("const")
    k_if         = p.cstr("if")
    k_else       = p.cstr("else")
    k_while      = p.cstr("while")
    k_for        = p.cstr("for")
    k_function   = p.cstr("function")
    k_return     = p.cstr("return")
    k_doc_write  = p.cstr("document.write")
    k_doc_title  = p.cstr("document.title")
    k_doc_bg     = p.cstr("document.body.style.backgroundColor")

    # Helper: Value struct layout (304 bytes):
    #   +0x00: type (0=int, 1=str)
    #   +0x08: ival (s64)
    #   +0x10: sval (char[272], NUL-terminated)

    # ------------------------------------------------------------------
    # _js_skip_ws(vm=X0): skips whitespace, // line comments, /* block comments */
    # ------------------------------------------------------------------
    with p.func("_js_skip_ws"):
        p.ldr(X1, X0, JVS_CUR)
        p.ldr(X2, X0, JVS_END)
        p.label(".loop")
        p.cmp(X1, X2); p.bhs(".done")
        p.ldrb(W3, X1, 0)
        p.cmp_imm(W3, ord(" ")); p.bls(".adv")
        p.cmp_imm(W3, ord("/")); p.bne(".done")
        p.add_imm(X4, X1, 1); p.cmp(X4, X2); p.bhs(".done")
        p.ldrb(W4, X1, 1)
        p.cmp_imm(W4, ord("/")); p.bne(".try_blk")
        # // comment
        p.add_imm(X1, X1, 2)
        p.label(".lcmt")
        p.cmp(X1, X2); p.bhs(".done")
        p.ldrb_post(W3, X1, 1)
        p.cmp_imm(W3, ord("\n")); p.bne(".lcmt")
        p.b(".loop")
        p.label(".try_blk")
        p.cmp_imm(W4, ord("*")); p.bne(".done")
        p.add_imm(X1, X1, 2)
        p.label(".bcmt")
        p.add_imm(X4, X1, 1); p.cmp(X4, X2); p.bhs(".done")
        p.ldrb(W3, X1, 0); p.ldrb(W4, X1, 1); p.add_imm(X1, X1, 1)
        p.cmp_imm(W3, ord("*")); p.bne(".bcmt")
        p.cmp_imm(W4, ord("/")); p.bne(".bcmt")
        p.add_imm(X1, X1, 1); p.b(".loop")
        p.label(".adv")
        p.add_imm(X1, X1, 1); p.b(".loop")
        p.label(".done")
        p.str(X1, X0, JVS_CUR)
        p.ret()

    # ------------------------------------------------------------------
    # _js_read_ident(vm=X0, out=X1) -> X0: len (reads [A-Za-z0-9_$.])
    # ------------------------------------------------------------------
    with p.func("_js_read_ident"):
        p.prologue([X19, X20])
        p.mov(X19, X0); p.mov(X20, X1)
        p.bl("_js_skip_ws")
        p.ldr(X2, X19, JVS_CUR)
        p.ldr(X3, X19, JVS_END)
        p.mov_imm(X4, 0)
        p.label(".loop")
        p.cmp(X2, X3); p.bhs(".done")
        p.ldrb(W5, X2, 0)
        # Allow A-Z, a-z, _, $, '.' (and 0-9 if X4 > 0)
        p.orr_imm(W6, W5, 0x20)
        p.sub_imm(W6, W6, ord("a")); p.cmp_imm(W6, 25); p.bls(".ok")
        p.cmp_imm(W5, ord("_")); p.beq(".ok")
        p.cmp_imm(W5, ord("$")); p.beq(".ok")
        p.cbz(X4, ".done")
        p.cmp_imm(W5, ord(".")); p.beq(".ok")
        p.sub_imm(W6, W5, ord("0")); p.cmp_imm(W6, 9); p.bhi(".done")
        p.label(".ok")
        p.cmp_imm(X4, 60); p.bhs(".skip")
        p.strb_reg(W5, X20, X4)
        p.add_imm(X4, X4, 1)
        p.label(".skip")
        p.add_imm(X2, X2, 1); p.b(".loop")
        p.label(".done")
        p.strb_reg(WZR, X20, X4)
        p.str(X2, X19, JVS_CUR)
        p.mov(X0, X4)
        p.epilogue([X19, X20])

    # ------------------------------------------------------------------
    # _js_find_var(vm=X0, name=X1, create=X2) -> X0: var_ptr or 0
    # Searches BACKWARDS from var_cnt-1 so local call-frame params & `var`s shadow outer frames!
    # create: 0=lookup only, 1=find-or-create (full scope), 2=local decl (search >= JVS_FRAME_BASE only)
    # ------------------------------------------------------------------
    with p.func("_js_find_var"):
        p.prologue([X19, X20, X21, X22, X23, X24])
        p.mov(X19, X0); p.mov(X20, X1); p.mov(X21, X2)
        p.ldr(X22, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, JS_VARS_BASE); p.add(X22, X22, X9)
        p.ldr(X23, X19, JVS_VAR_CNT)
        # Search floor = JVS_FRAME_BASE if create == 2, else 0
        p.mov_imm(X24, 0)
        p.cmp_imm(X21, 2); p.bne(".start_scan")
        p.ldr(X24, X19, JVS_FRAME_BASE)
        p.label(".start_scan")
        p.mov(X9, X23)                 # i = var_cnt .. floor+1 (checks index i-1)
        p.label(".loop")
        p.cmp(X9, X24); p.bls(".not_found")
        p.sub_imm(X9, X9, 1)
        p.mov_imm(X10, JS_VAR_SIZE); p.mul(X10, X9, X10); p.add(X0, X22, X10)
        p.mov(X1, X20)
        p.sub_imm(SP, SP, 16); p.str(X9, SP, 0)
        p.bl("strcmp")
        p.ldr(X9, SP, 0); p.add_imm(SP, SP, 16)
        p.cbnz(X0, ".loop")
        p.mov_imm(X10, JS_VAR_SIZE); p.mul(X10, X9, X10); p.add(X0, X22, X10)
        p.b(".done")

        p.label(".not_found")
        p.cbz(X21, ".ret_null")
        p.cmp_imm(X23, JS_VAR_CAP); p.bhs(".ret_null")
        p.mov_imm(X10, JS_VAR_SIZE); p.mul(X10, X23, X10); p.add(X22, X22, X10)
        p.add_imm(X23, X23, 1); p.str(X23, X19, JVS_VAR_CNT)
        p.mov(X0, X22); p.mov_imm(X1, 0); p.mov_imm(X2, JS_VAR_SIZE); p.bl("memset")
        p.mov(X0, X22); p.mov(X1, X20); p.mov_imm(X2, 30); p.bl("memcpy")
        p.strb(WZR, X22, 30)
        p.mov(X0, X22); p.b(".done")

        p.label(".ret_null")
        p.mov_imm(X0, 0)
        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24])

    # ------------------------------------------------------------------
    # _js_val_to_str(val=X0, out=X1) -> X0: len
    # Converts Value (int or str) into a NUL-terminated ASCII string in `out`!
    # ------------------------------------------------------------------
    with p.func("_js_val_to_str"):
        p.prologue([X19, X20])
        p.mov(X19, X0); p.mov(X20, X1)
        p.ldr(X2, X19, 0)              # type
        p.cbnz(X2, ".is_str")
        p.ldr(X1, X19, 8)              # signed ival
        p.cmp_imm(X1, 0); p.bge(".pos")
        p.mov_imm(W3, ord("-")); p.strb(W3, X20, 0)
        p.add_imm(X0, X20, 1); p.neg(X1, X1); p.bl("itoa_u64")
        p.add_imm(X0, X0, 1); p.b(".done")
        p.label(".pos")
        p.mov(X0, X20); p.bl("itoa_u64"); p.b(".done")
        p.label(".is_str")
        p.mov(X0, X20); p.add_imm(X1, X19, 16); p.bl("strcpy_end")
        p.sub(X0, X0, X20)
        p.label(".done")
        p.epilogue([X19, X20])

    # ------------------------------------------------------------------
    # _js_eval_primary(vm=X0, out_val=X1)
    # Evaluates: int literal, string literal, parenthesized expr, unary '-', variable, OR recursive user function call!
    # ------------------------------------------------------------------
    with p.func("_js_eval_primary"):
        # Stack: [0..63]=ident, [64..367]=arg1 Value, [368..671]=arg2 Value, [672..703]=saved call frame
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=720)
        p.mov(X19, X0); p.mov(X20, X1)
        p.str(XZR, X20, 0); p.str(XZR, X20, 8); p.strb(WZR, X20, 16)

        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X21, X19, JVS_CUR)
        p.ldr(X22, X19, JVS_END)
        p.cmp(X21, X22); p.bhs(".done")
        p.ldrb(W0, X21, 0)

        # Parenthesized '( expr )'
        p.cmp_imm(W0, ord("(")); p.bne(".chk_neg")
        p.add_imm(X21, X21, 1); p.str(X21, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X21, X19, JVS_CUR); p.cmp(X21, X22); p.bhs(".done")
        p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord(")")); p.bne(".done")
        p.add_imm(X21, X21, 1); p.str(X21, X19, JVS_CUR)
        p.b(".done")

        # Unary minus '-'
        p.label(".chk_neg")
        p.cmp_imm(W0, ord("-")); p.bne(".chk_str")
        p.add_imm(X21, X21, 1); p.str(X21, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, X20); p.bl("_js_eval_primary")
        p.ldr(X0, X20, 8); p.neg(X0, X0); p.str(X0, X20, 8)
        p.b(".done")

        # String literal "..." or '...'
        p.label(".chk_str")
        p.cmp_imm(W0, ord('"')); p.beq(".do_str")
        p.cmp_imm(W0, ord("'")); p.bne(".chk_num")
        p.label(".do_str")
        p.mov(W9, W0)                  # quote char
        p.add_imm(X21, X21, 1)
        p.mov_imm(X10, 1); p.str(X10, X20, 0)  # type = str
        p.add_imm(X11, X20, 16)        # dst sval
        p.mov_imm(X12, 0)              # len
        p.label(".sloop")
        p.cmp(X21, X22); p.bhs(".send")
        p.ldrb_post(W0, X21, 1)
        p.cmp(W0, W9); p.beq(".send")
        p.cmp_imm(W0, ord("\\")); p.bne(".sput")
        p.cmp(X21, X22); p.bhs(".send")
        p.ldrb_post(W0, X21, 1)
        p.cmp_imm(W0, ord("n")); p.bne(".sput")
        p.mov_imm(W0, ord("\n"))
        p.label(".sput")
        p.cmp_imm(X12, 268); p.bhs(".sloop")
        p.strb_reg(W0, X11, X12)
        p.add_imm(X12, X12, 1)
        p.b(".sloop")
        p.label(".send")
        p.strb_reg(WZR, X11, X12)
        p.str(X21, X19, JVS_CUR)
        p.b(".done")

        # Integer literal
        p.label(".chk_num")
        p.sub_imm(W1, W0, ord("0")); p.cmp_imm(W1, 9); p.bhi(".chk_var")
        p.mov(X0, X21); p.sub(X1, X22, X21); p.bl("atoi_u64")
        p.add(X21, X21, X1); p.str(X21, X19, JVS_CUR)
        p.str(XZR, X20, 0); p.str(X0, X20, 8)
        p.b(".done")

        # Variable reference OR user-defined function call `foo(arg1, arg2)`!
        p.label(".chk_var")
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.cbz(X0, ".done")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X21, X19, JVS_CUR); p.cmp(X21, X22); p.bhs(".var_lu")
        p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord("(")); p.bne(".var_lu")

        # --- Function Call! ---
        p.add_imm(X21, X21, 1); p.str(X21, X19, JVS_CUR)
        # Zero arg1 & arg2
        p.add_imm(X0, SP, 64); p.mov_imm(X1, 0); p.mov_imm(X2, 304); p.bl("memset")
        p.add_imm(X0, SP, 368); p.mov_imm(X1, 0); p.mov_imm(X2, 304); p.bl("memset")

        # Parse optional arg1 and arg2
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X21, X19, JVS_CUR); p.cmp(X21, X22); p.bhs(".fc_lookup")
        p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord(")")); p.beq(".fc_close")
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X21, X19, JVS_CUR); p.cmp(X21, X22); p.bhs(".fc_lookup")
        p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord(",")); p.bne(".fc_close")
        p.add_imm(X21, X21, 1); p.str(X21, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 368); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.label(".fc_close")
        p.ldr(X21, X19, JVS_CUR); p.cmp(X21, X22); p.bhs(".fc_lookup")
        p.ldrb(W0, X21, 0); p.cmp_imm(W0, ord(")")); p.bne(".fc_lookup")
        p.add_imm(X21, X21, 1); p.str(X21, X19, JVS_CUR)

        # Look up function name [SP] in JS_FUNCS_BASE
        p.label(".fc_lookup")
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.mov_imm(X9, JS_FUNCS_BASE); p.add(X23, X23, X9)
        p.ldr(X24, X19, JVS_FUNC_CNT)
        p.mov_imm(X21, 0)
        p.label(".fc_scan")
        p.cmp(X21, X24); p.bhs(".done")
        p.add(X0, X23, X21, "lsl", 6)
        p.mov(X1, SP); p.bl("strcmp")
        p.cbz(X0, ".fc_exec")
        p.add_imm(X21, X21, 1); p.b(".fc_scan")

        p.label(".fc_exec")
        p.add(X23, X23, X21, "lsl", 6) # X23 = fn entry ptr
        p.ldr(X0, X19, JVS_STEPS); p.cbz(X0, ".done")
        p.ldr(X0, X19, JVS_CALL_DEPTH); p.cmp_imm(X0, 20); p.bhs(".done")
        p.add_imm(X0, X0, 1); p.str(X0, X19, JVS_CALL_DEPTH)
        # Save caller frame (CUR, VAR_CNT, FRAME_BASE, RET_FLAG) at [SP+672..703]
        p.ldr(X0, X19, JVS_CUR);        p.str(X0, SP, 672)
        p.ldr(X0, X19, JVS_VAR_CNT);    p.str(X0, SP, 680)
        p.ldr(X1, X19, JVS_FRAME_BASE); p.str(X1, SP, 688)
        p.ldr(X1, X19, JVS_RET_FLAG);   p.str(X1, SP, 696)
        # Enter callee lexical frame
        p.str(X0, X19, JVS_FRAME_BASE)
        p.str(XZR, X19, JVS_RET_FLAG)
        p.add_imm(X0, X19, JVS_RET_VAL); p.mov_imm(X1, 0); p.mov_imm(X2, 304); p.bl("memset")

        # Bind param1 if present
        p.ldrb(W0, X23, JF_P1); p.cbz(W0, ".fc_p2")
        p.mov(X0, X19); p.add_imm(X1, X23, JF_P1); p.mov_imm(X2, 2); p.bl("_js_find_var")
        p.cbz(X0, ".fc_p2")
        p.ldr(X1, SP, 64); p.str(X1, X0, JV_TYPE)
        p.ldr(X1, SP, 72); p.str(X1, X0, JV_IVAL)
        p.add_imm(X0, X0, JV_SVAL); p.add_imm(X1, SP, 80); p.bl("strcpy_end")

        # Bind param2 if present
        p.label(".fc_p2")
        p.ldrb(W0, X23, JF_P2); p.cbz(W0, ".fc_run")
        p.mov(X0, X19); p.add_imm(X1, X23, JF_P2); p.mov_imm(X2, 2); p.bl("_js_find_var")
        p.cbz(X0, ".fc_run")
        p.ldr(X1, SP, 368); p.str(X1, X0, JV_TYPE)
        p.ldr(X1, SP, 376); p.str(X1, X0, JV_IVAL)
        p.add_imm(X0, X0, JV_SVAL); p.add_imm(X1, SP, 384); p.bl("strcpy_end")

        # Execute function body `{ ... }`!
        p.label(".fc_run")
        p.ldr(X0, X23, JF_BODY); p.str(X0, X19, JVS_CUR)
        p.mov(X0, X19); p.bl("_js_exec_stmt")

        # Copy JVS_RET_VAL -> out_val (X20)
        p.mov(X0, X20); p.add_imm(X1, X19, JVS_RET_VAL); p.mov_imm(X2, 304); p.bl("memcpy")

        # Restore caller frame!
        p.ldr(X0, SP, 672); p.str(X0, X19, JVS_CUR)
        p.ldr(X0, SP, 680); p.str(X0, X19, JVS_VAR_CNT)
        p.ldr(X0, SP, 688); p.str(X0, X19, JVS_FRAME_BASE)
        p.ldr(X0, SP, 696); p.str(X0, X19, JVS_RET_FLAG)
        p.ldr(X0, X19, JVS_CALL_DEPTH); p.sub_imm(X0, X0, 1); p.str(X0, X19, JVS_CALL_DEPTH)
        p.b(".done")

        # Plain variable lookup
        p.label(".var_lu")
        p.mov(X0, X19); p.mov(X1, SP); p.mov_imm(X2, 0); p.bl("_js_find_var")
        p.cbz(X0, ".done")
        p.ldr(X1, X0, JV_TYPE); p.str(X1, X20, 0)
        p.ldr(X1, X0, JV_IVAL); p.str(X1, X20, 8)
        p.add_imm(X1, X0, JV_SVAL); p.add_imm(X0, X20, 16); p.bl("strcpy_end")

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=720)

    # ------------------------------------------------------------------
    # _js_eval_mul(vm=X0, out_val=X1): handles *, /, %
    # ------------------------------------------------------------------
    with p.func("_js_eval_mul"):
        p.prologue([X19, X20, X21], stack_bytes=320)
        p.mov(X19, X0); p.mov(X20, X1)
        p.bl("_js_eval_primary")

        p.label(".loop")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X1, X19, JVS_CUR); p.ldr(X2, X19, JVS_END)
        p.cmp(X1, X2); p.bhs(".done")
        p.ldrb(W21, X1, 0)
        p.cmp_imm(W21, ord("*")); p.beq(".op")
        p.cmp_imm(W21, ord("/")); p.beq(".op")
        p.cmp_imm(W21, ord("%")); p.bne(".done")

        p.label(".op")
        p.add_imm(X1, X1, 1); p.str(X1, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_eval_primary")
        p.ldr(X3, X20, 8)              # lhs
        p.ldr(X4, SP, 8)               # rhs
        p.cmp_imm(W21, ord("*")); p.bne(".div")
        p.mul(X3, X3, X4); p.b(".st")
        p.label(".div")
        p.cbz(X4, ".st")               # guard div-by-zero
        p.sdiv(X5, X3, X4)
        p.cmp_imm(W21, ord("/")); p.bne(".mod")
        p.mov(X3, X5); p.b(".st")
        p.label(".mod")
        p.msub(X3, X5, X4, X3)         # lhs - (lhs/rhs)*rhs
        p.label(".st")
        p.str(XZR, X20, 0); p.str(X3, X20, 8)
        p.b(".loop")

        p.label(".done")
        p.epilogue([X19, X20, X21], stack_bytes=320)

    # ------------------------------------------------------------------
    # _js_eval_add(vm=X0, out_val=X1): handles + (int add OR string concat!) and -
    # ------------------------------------------------------------------
    with p.func("_js_eval_add"):
        # Stack: [0..303]=rhs Value, [304..591]=concat scratch str
        p.prologue([X19, X20, X21], stack_bytes=608)
        p.mov(X19, X0); p.mov(X20, X1)
        p.bl("_js_eval_mul")

        p.label(".loop")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X1, X19, JVS_CUR); p.ldr(X2, X19, JVS_END)
        p.cmp(X1, X2); p.bhs(".done")
        p.ldrb(W21, X1, 0)
        p.cmp_imm(W21, ord("+")); p.beq(".chk_not_pp")
        p.cmp_imm(W21, ord("-")); p.bne(".done")
        p.label(".chk_not_pp")
        # Don't consume '++' or '+=' here
        p.add_imm(X3, X1, 1); p.cmp(X3, X2); p.bhs(".op")
        p.ldrb(W4, X1, 1)
        p.cmp(W4, W21); p.beq(".done")
        p.cmp_imm(W4, ord("=")); p.beq(".done")

        p.label(".op")
        p.add_imm(X1, X1, 1); p.str(X1, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_eval_mul")

        p.cmp_imm(W21, ord("-")); p.beq(".do_sub")
        # If either lhs or rhs is a string, do string concatenation!
        p.ldr(X3, X20, 0); p.ldr(X4, SP, 0)
        p.orr(X5, X3, X4)
        p.cbnz(X5, ".do_concat")
        p.ldr(X3, X20, 8); p.ldr(X4, SP, 8); p.add(X3, X3, X4)
        p.str(X3, X20, 8); p.b(".loop")

        p.label(".do_concat")
        p.mov(X0, X20); p.add_imm(X1, SP, 304); p.bl("_js_val_to_str")
        p.mov(X21, X0)                 # lhs len
        p.mov(X0, SP); p.add_imm(X1, SP, 304); p.add(X1, X1, X21); p.bl("_js_val_to_str")
        p.add(X21, X21, X0)            # total len
        p.cmp_imm(X21, 268); p.mov_imm(X0, 268); p.csel(X21, X0, X21, "hi")
        p.mov_imm(X0, 1); p.str(X0, X20, 0)  # type = str
        p.add_imm(X0, X20, 16); p.add_imm(X1, SP, 304); p.mov(X2, X21); p.bl("memcpy")
        p.add_imm(X0, X20, 16); p.strb_reg(WZR, X0, X21)
        p.b(".loop")

        p.label(".do_sub")
        p.ldr(X3, X20, 8); p.ldr(X4, SP, 8); p.sub(X3, X3, X4)
        p.str(XZR, X20, 0); p.str(X3, X20, 8)
        p.b(".loop")

        p.label(".done")
        p.epilogue([X19, X20, X21], stack_bytes=608)

    # ------------------------------------------------------------------
    # _js_eval_expr(vm=X0, out_val=X1): handles comparisons <, <=, >, >=, ==, !=
    # ------------------------------------------------------------------
    with p.func("_js_eval_expr"):
        p.prologue([X19, X20, X21, X22], stack_bytes=320)
        p.mov(X19, X0); p.mov(X20, X1)
        p.bl("_js_eval_add")

        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X1, X19, JVS_CUR); p.ldr(X2, X19, JVS_END)
        p.cmp(X1, X2); p.bhs(".done")
        p.ldrb(W21, X1, 0)             # first op char
        p.mov_imm(W22, 0)              # second op char
        p.add_imm(X3, X1, 1); p.cmp(X3, X2); p.bhs(".chk")
        p.ldrb(W22, X1, 1)

        p.label(".chk")
        # Identify comparison op code: 1=<, 2=<=, 3=>, 4=>=, 5===, 6=!=
        p.cmp_imm(W21, ord("<")); p.bne(".c_gt")
        p.cmp_imm(W22, ord("=")); p.bne(".c_lt1")
        p.add_imm(X1, X1, 2); p.mov_imm(X21, 2); p.b(".do_cmp")
        p.label(".c_lt1")
        p.add_imm(X1, X1, 1); p.mov_imm(X21, 1); p.b(".do_cmp")

        p.label(".c_gt")
        p.cmp_imm(W21, ord(">")); p.bne(".c_eq")
        p.cmp_imm(W22, ord("=")); p.bne(".c_gt1")
        p.add_imm(X1, X1, 2); p.mov_imm(X21, 4); p.b(".do_cmp")
        p.label(".c_gt1")
        p.add_imm(X1, X1, 1); p.mov_imm(X21, 3); p.b(".do_cmp")

        p.label(".c_eq")
        p.cmp_imm(W21, ord("=")); p.bne(".c_ne")
        p.cmp_imm(W22, ord("=")); p.bne(".done")
        p.add_imm(X1, X1, 2); p.mov_imm(X21, 5)
        # Skip optional 3rd '=' for '==='
        p.cmp(X1, X2); p.bhs(".do_cmp")
        p.ldrb(W0, X1, 0); p.cmp_imm(W0, ord("=")); p.bne(".do_cmp")
        p.add_imm(X1, X1, 1); p.b(".do_cmp")

        p.label(".c_ne")
        p.cmp_imm(W21, ord("!")); p.bne(".done")
        p.cmp_imm(W22, ord("=")); p.bne(".done")
        p.add_imm(X1, X1, 2); p.mov_imm(X21, 6)
        p.cmp(X1, X2); p.bhs(".do_cmp")
        p.ldrb(W0, X1, 0); p.cmp_imm(W0, ord("=")); p.bne(".do_cmp")
        p.add_imm(X1, X1, 1)

        p.label(".do_cmp")
        p.str(X1, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_eval_add")
        p.ldr(X3, X20, 8); p.ldr(X4, SP, 8)
        p.cmp(X3, X4)
        p.cmp_imm(X21, 1); p.bne(".o2")
        p.cmp(X3, X4); p.cset(X0, "lt"); p.b(".st")
        p.label(".o2")
        p.cmp_imm(X21, 2); p.bne(".o3")
        p.cmp(X3, X4); p.cset(X0, "le"); p.b(".st")
        p.label(".o3")
        p.cmp_imm(X21, 3); p.bne(".o4")
        p.cmp(X3, X4); p.cset(X0, "gt"); p.b(".st")
        p.label(".o4")
        p.cmp_imm(X21, 4); p.bne(".o5")
        p.cmp(X3, X4); p.cset(X0, "ge"); p.b(".st")
        p.label(".o5")
        p.cmp_imm(X21, 5); p.bne(".o6")
        p.cmp(X3, X4); p.cset(X0, "eq"); p.b(".st")
        p.label(".o6")
        p.cmp(X3, X4); p.cset(X0, "ne")

        p.label(".st")
        p.str(XZR, X20, 0); p.str(X0, X20, 8)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22], stack_bytes=320)

    # ------------------------------------------------------------------
    # _js_skip_block(vm=X0): skips either `{ ... }` (brace-matched) or single stmt to `;`
    # ------------------------------------------------------------------
    with p.func("_js_skip_block"):
        p.prologue([X19])
        p.mov(X19, X0)
        p.bl("_js_skip_ws")
        p.ldr(X1, X19, JVS_CUR); p.ldr(X2, X19, JVS_END)
        p.cmp(X1, X2); p.bhs(".done")
        p.ldrb(W0, X1, 0)
        p.cmp_imm(W0, ord("{")); p.bne(".skip_semi")
        p.mov_imm(X3, 0)
        p.label(".bloop")
        p.cmp(X1, X2); p.bhs(".save")
        p.ldrb_post(W0, X1, 1)
        p.cmp_imm(W0, ord("{")); p.bne(".bc")
        p.add_imm(X3, X3, 1); p.b(".bloop")
        p.label(".bc")
        p.cmp_imm(W0, ord("}")); p.bne(".bloop")
        p.subs_imm(X3, X3, 1); p.bne(".bloop")
        p.b(".save")
        p.label(".skip_semi")
        p.cmp(X1, X2); p.bhs(".save")
        p.ldrb_post(W0, X1, 1)
        p.cmp_imm(W0, ord(";")); p.bne(".skip_semi")
        p.label(".save")
        p.str(X1, X19, JVS_CUR)
        p.label(".done")
        p.epilogue([X19])

    # ------------------------------------------------------------------
    # _js_exec_stmt(vm=X0) -> executes 1 statement or `{ block }`
    # ------------------------------------------------------------------
    with p.func("_js_exec_stmt"):
        # Stack: [0..63]=ident, [64..367]=val, [368..431]=loop pointers (cond, step, body, after)
        p.prologue([X19, X20, X21, X22, X23, X24], stack_bytes=448)
        p.mov(X19, X0)

        # Decrement step budget
        p.ldr(X1, X19, JVS_STEPS)
        p.cbz(X1, ".done")
        p.sub_imm(X1, X1, 1); p.str(X1, X19, JVS_STEPS)

        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.ldr(X21, X19, JVS_END)
        p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0)

        # Empty ';'
        p.cmp_imm(W0, ord(";")); p.bne(".chk_blk")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR); p.b(".done")

        # Block '{ ... }'
        p.label(".chk_blk")
        p.cmp_imm(W0, ord("{")); p.bne(".read_kw")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.label(".blk_loop")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord("}")); p.beq(".blk_end")
        p.ldr(X1, X19, JVS_STEPS); p.cbz(X1, ".done")
        p.ldr(X1, X19, JVS_RET_FLAG); p.cbnz(X1, ".done")
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        p.b(".blk_loop")
        p.label(".blk_end")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.b(".done")

        # Read identifier / keyword
        p.label(".read_kw")
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.cbnz(X0, ".dispatch_kw")
        # Unknown symbol: skip past ';' or '}' to prevent infinite loop!
        p.ldr(X20, X19, JVS_CUR); p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.b(".done")

        p.label(".dispatch_kw")
        def kw(klbl: str, tgt: str) -> None:
            p.mov(X0, SP); p.adr(X1, klbl); p.bl("strcmp"); p.cbz(X0, tgt)

        kw(k_var,       ".do_vardecl")
        kw(k_let,       ".do_vardecl")
        kw(k_const,     ".do_vardecl")
        kw(k_if,        ".do_if")
        kw(k_while,     ".do_while")
        kw(k_for,       ".do_for")
        kw(k_function,  ".do_function")
        kw(k_return,    ".do_return")
        kw(k_doc_write, ".do_doc_write")
        kw(k_doc_title, ".do_doc_title")
        kw(k_doc_bg,    ".do_doc_bg")
        p.mov_imm(X24, 1)              # create=1 (update outer or create)
        p.b(".do_assign")

        # --- var / let / const <name> = <expr>; ---
        p.label(".do_vardecl")
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.cbz(X0, ".skip_to_semi")
        p.mov_imm(X24, 2)              # create=2 (frame-local declaration!)
        p.b(".do_assign")

        # --- function <name>(p1, p2) { ... } ---
        p.label(".do_function")
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.cbz(X0, ".skip_to_semi")
        p.ldr(X22, X19, JVS_FUNC_CNT)
        p.cmp_imm(X22, JF_CAP); p.bhs(".fn_skip_hdr")
        p.add_imm(X0, X22, 1); p.str(X0, X19, JVS_FUNC_CNT)
        p.ldr(X23, STATE, ST_PTR_SCRATCH); p.mov_imm(X9, JS_FUNCS_BASE); p.add(X23, X23, X9)
        p.add(X23, X23, X22, "lsl", 6) # X23 = new fn slot
        p.mov(X0, X23); p.mov_imm(X1, 0); p.mov_imm(X2, JF_SIZE); p.bl("memset")
        p.mov(X0, X23); p.mov(X1, SP); p.mov_imm(X2, 23); p.bl("memcpy")
        p.strb(WZR, X23, 23)
        # Parse '(p1 [, p2])'
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("(")); p.bne(".fn_body")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord(")")); p.beq(".fn_rp")
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.add_imm(X0, X23, JF_P1); p.mov(X1, SP); p.mov_imm(X2, 15); p.bl("memcpy")
        p.strb(WZR, X23, JF_P1 + 15)
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord(",")); p.bne(".fn_rp")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.add_imm(X0, X23, JF_P2); p.mov(X1, SP); p.mov_imm(X2, 15); p.bl("memcpy")
        p.strb(WZR, X23, JF_P2 + 15)
        p.label(".fn_rp")
        p.ldr(X20, X19, JVS_CUR)
        p.label(".fn_rp_l")
        p.cmp(X20, X21); p.bhs(".done")
        p.ldrb_post(W0, X20, 1); p.cmp_imm(W0, ord(")")); p.bne(".fn_rp_l")
        p.str(X20, X19, JVS_CUR)
        p.label(".fn_body")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.str(X20, X23, JF_BODY)
        p.mov(X0, X19); p.bl("_js_skip_block"); p.b(".done")
        p.label(".fn_skip_hdr")
        p.ldr(X20, X19, JVS_CUR)
        p.label(".fsh_l")
        p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("{")); p.beq(".fsh_b")
        p.add_imm(X20, X20, 1); p.b(".fsh_l")
        p.label(".fsh_b")
        p.str(X20, X19, JVS_CUR); p.mov(X0, X19); p.bl("_js_skip_block"); p.b(".done")

        # --- return [expr]; ---
        p.label(".do_return")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".ret_set")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord(";")); p.beq(".ret_set")
        p.cmp_imm(W0, ord("}")); p.beq(".ret_set")
        # Evaluate into stack slot [SP+64] first so recursive calls in expr don't clobber JVS_RET_VAL!
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.add_imm(X0, X19, JVS_RET_VAL); p.add_imm(X1, SP, 64); p.mov_imm(X2, 304); p.bl("memcpy")
        p.label(".ret_set")
        p.mov_imm(X0, 1); p.str(X0, X19, JVS_RET_FLAG)
        p.b(".skip_to_semi")

        # --- document.write( <expr> ); ---
        p.label(".do_doc_write")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("(")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        # Convert evaluated Value at SP+64 to string directly into JS_OUT_BASE + out_len!
        p.ldr(X22, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, JS_OUT_BASE); p.add(X22, X22, X9)
        p.ldr(X23, X19, JVS_OUT_LEN)
        p.mov_imm(X9, JS_OUT_CAP - 300)
        p.cmp(X23, X9); p.bhs(".dw_close")
        p.add_imm(X0, SP, 64); p.add(X1, X22, X23); p.bl("_js_val_to_str")
        p.add(X23, X23, X0); p.str(X23, X19, JVS_OUT_LEN)
        p.label(".dw_close")
        p.b(".skip_to_semi")

        # --- document.title = <expr>; ---
        p.label(".do_doc_title")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("=")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.add_imm(X0, SP, 64); p.ldr(X1, STATE, ST_PTR_TITLE); p.bl("_js_val_to_str")
        p.str(X0, STATE, ST_TITLE_LEN)
        p.b(".skip_to_semi")

        # --- document.body.style.backgroundColor = "#..."; ---
        p.label(".do_doc_bg")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("=")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.add_imm(X0, SP, 80); p.bl("strlen")
        p.mov(X1, X0); p.add_imm(X0, SP, 80); p.bl("parse_css_color")
        p.cbz(X1, ".skip_to_semi")
        p.str(X0, STATE, ST_PAGE_BG)
        p.b(".skip_to_semi")

        # --- if (cond) stmt [else stmt] ---
        p.label(".do_if")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("(")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord(")")); p.bne(".done")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.ldr(X22, SP, 72)             # truthiness = ival != 0
        p.cbz(X22, ".if_false")
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        # Check & skip optional 'else'
        p.ldr(X23, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.mov(X0, SP); p.adr(X1, k_else); p.bl("strcmp")
        p.cbnz(X0, ".if_restore")
        p.mov(X0, X19); p.bl("_js_skip_block"); p.b(".done")
        p.label(".if_restore")
        p.str(X23, X19, JVS_CUR); p.b(".done")
        p.label(".if_false")
        p.mov(X0, X19); p.bl("_js_skip_block")
        p.ldr(X23, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.bl("_js_read_ident")
        p.mov(X0, SP); p.adr(X1, k_else); p.bl("strcmp")
        p.cbnz(X0, ".if_restore")
        p.mov(X0, X19); p.bl("_js_exec_stmt"); p.b(".done")

        # --- while (cond) stmt ---
        p.label(".do_while")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("(")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.str(X20, SP, 368)            # [SP+368] = cond_ptr
        p.label(".w_loop")
        p.ldr(X0, X19, JVS_STEPS); p.cbz(X0, ".done")
        p.ldr(X0, X19, JVS_RET_FLAG); p.cbnz(X0, ".done")
        p.ldr(X0, SP, 368); p.str(X0, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord(")")); p.bne(".done")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.ldr(X0, SP, 72)
        p.cbz(X0, ".w_exit")
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        p.b(".w_loop")
        p.label(".w_exit")
        p.mov(X0, X19); p.bl("_js_skip_block"); p.b(".done")

        # --- for (init; cond; step) stmt ---
        p.label(".do_for")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W0, X20, 0); p.cmp_imm(W0, ord("(")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        # 1. Execute init statement (consumes up to first ';')
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        # 2. Record cond_ptr at [SP+368], scan to next ';' -> step_ptr [SP+376], scan to ')' -> body_ptr [SP+384]
        p.ldr(X20, X19, JVS_CUR); p.str(X20, SP, 368)
        p.label(".f_sc1")
        p.cmp(X20, X21); p.bhs(".done")
        p.ldrb_post(W0, X20, 1); p.cmp_imm(W0, ord(";")); p.bne(".f_sc1")
        p.str(X20, SP, 376)            # step_ptr
        p.mov_imm(X2, 1)               # paren depth
        p.label(".f_sc2")
        p.cmp(X20, X21); p.bhs(".done")
        p.ldrb_post(W0, X20, 1)
        p.cmp_imm(W0, ord("(")); p.bne(".f_cp")
        p.add_imm(X2, X2, 1); p.b(".f_sc2")
        p.label(".f_cp")
        p.cmp_imm(W0, ord(")")); p.bne(".f_sc2")
        p.subs_imm(X2, X2, 1); p.bne(".f_sc2")
        p.str(X20, SP, 384)            # body_ptr

        p.label(".f_loop")
        p.ldr(X0, X19, JVS_STEPS); p.cbz(X0, ".f_exit")
        p.ldr(X0, X19, JVS_RET_FLAG); p.cbnz(X0, ".done")
        p.ldr(X0, SP, 368); p.str(X0, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.ldr(X0, SP, 72); p.cbz(X0, ".f_exit")
        # Run body
        p.ldr(X0, SP, 384); p.str(X0, X19, JVS_CUR)
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        p.ldr(X0, X19, JVS_RET_FLAG); p.cbnz(X0, ".done")
        # Run step (temporarily limit JVS_END to body_ptr - 1 so step stops cleanly before ')')
        p.ldr(X24, X19, JVS_END)
        p.ldr(X0, SP, 384); p.sub_imm(X0, X0, 1); p.str(X0, X19, JVS_END)
        p.ldr(X0, SP, 376); p.str(X0, X19, JVS_CUR)
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        p.str(X24, X19, JVS_END)
        p.b(".f_loop")

        p.label(".f_exit")
        p.ldr(X0, SP, 384); p.str(X0, X19, JVS_CUR)
        p.mov(X0, X19); p.bl("_js_skip_block"); p.b(".done")

        # --- Assignment / increment: x = expr | x += expr | x -= expr | x++ | x-- ---
        p.label(".do_assign")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X20, X19, JVS_CUR); p.cmp(X20, X21); p.bhs(".done")
        p.ldrb(W22, X20, 0)
        p.mov_imm(W23, 0)
        p.add_imm(X1, X20, 1); p.cmp(X1, X21); p.bhs(".a_chk")
        p.ldrb(W23, X20, 1)

        p.label(".a_chk")
        # x++ or x--
        p.cmp_imm(W22, ord("+")); p.bne(".a_mm")
        p.cmp_imm(W23, ord("+")); p.bne(".a_pe")
        p.add_imm(X20, X20, 2); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.mov_imm(X2, 1); p.bl("_js_find_var")
        p.cbz(X0, ".skip_to_semi")
        p.ldr(X1, X0, JV_IVAL); p.add_imm(X1, X1, 1); p.str(X1, X0, JV_IVAL)
        p.b(".skip_to_semi")

        p.label(".a_mm")
        p.cmp_imm(W22, ord("-")); p.bne(".a_eq")
        p.cmp_imm(W23, ord("-")); p.bne(".a_me")
        p.add_imm(X20, X20, 2); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.mov(X1, SP); p.mov_imm(X2, 1); p.bl("_js_find_var")
        p.cbz(X0, ".skip_to_semi")
        p.ldr(X1, X0, JV_IVAL); p.sub_imm(X1, X1, 1); p.str(X1, X0, JV_IVAL)
        p.b(".skip_to_semi")

        p.label(".a_pe")
        p.cmp_imm(W23, ord("=")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 2); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.mov(X1, SP); p.mov_imm(X2, 1); p.bl("_js_find_var")
        p.cbz(X0, ".skip_to_semi")
        p.ldr(X1, X0, JV_IVAL); p.ldr(X2, SP, 72); p.add(X1, X1, X2); p.str(X1, X0, JV_IVAL)
        p.b(".skip_to_semi")

        p.label(".a_me")
        p.cmp_imm(W23, ord("=")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 2); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.mov(X1, SP); p.mov_imm(X2, 1); p.bl("_js_find_var")
        p.cbz(X0, ".skip_to_semi")
        p.ldr(X1, X0, JV_IVAL); p.ldr(X2, SP, 72); p.sub(X1, X1, X2); p.str(X1, X0, JV_IVAL)
        p.b(".skip_to_semi")

        p.label(".a_eq")
        p.cmp_imm(W22, ord("=")); p.bne(".skip_to_semi")
        p.add_imm(X20, X20, 1); p.str(X20, X19, JVS_CUR)
        p.mov(X0, X19); p.add_imm(X1, SP, 64); p.bl("_js_eval_expr")
        p.mov(X0, X19); p.mov(X1, SP); p.mov(X2, X24); p.bl("_js_find_var")
        p.cbz(X0, ".skip_to_semi")
        p.ldr(X1, SP, 64); p.str(X1, X0, JV_TYPE)
        p.ldr(X1, SP, 72); p.str(X1, X0, JV_IVAL)
        p.add_imm(X0, X0, JV_SVAL); p.add_imm(X1, SP, 80); p.bl("strcpy_end")

        p.label(".skip_to_semi")
        p.ldr(X20, X19, JVS_CUR)
        p.label(".sts_l")
        p.cmp(X20, X21); p.bhs(".sts_sv")
        p.ldrb(W0, X20, 0)
        p.cmp_imm(W0, ord("}")); p.beq(".sts_sv")
        p.add_imm(X20, X20, 1)
        p.cmp_imm(W0, ord(";")); p.bne(".sts_l")
        p.label(".sts_sv")
        p.str(X20, X19, JVS_CUR)

        p.label(".done")
        p.epilogue([X19, X20, X21, X22, X23, X24], stack_bytes=448)

    # ------------------------------------------------------------------
    # js_eval_script(src=X0, len=X1) -> X0: out_html_ptr, X1: out_html_len
    # Evaluates `<script>` contents and returns any HTML emitted by `document.write(...)`!
    # ------------------------------------------------------------------
    with p.func("js_eval_script"):
        p.prologue([X19, X20, X21])
        p.ldr(X21, STATE, ST_PTR_SCRATCH)
        p.mov_imm(X9, JS_VM_STATE); p.add(X19, X21, X9)  # X19 = vm

        p.str(X0, X19, JVS_CUR)
        p.add(X2, X0, X1); p.str(X2, X19, JVS_END)
        p.str(XZR, X19, JVS_VAR_CNT)
        p.str(XZR, X19, JVS_OUT_LEN)
        p.str(XZR, X19, JVS_FUNC_CNT)
        p.str(XZR, X19, JVS_FRAME_BASE)
        p.str(XZR, X19, JVS_RET_FLAG)
        p.str(XZR, X19, JVS_CALL_DEPTH)
        p.mov_imm(X2, 4096); p.str(X2, X19, JVS_STEPS)

        p.label(".loop")
        p.mov(X0, X19); p.bl("_js_skip_ws")
        p.ldr(X1, X19, JVS_CUR); p.ldr(X2, X19, JVS_END)
        p.cmp(X1, X2); p.bhs(".done")
        p.ldr(X3, X19, JVS_STEPS); p.cbz(X3, ".done")
        p.mov(X0, X19); p.bl("_js_exec_stmt")
        p.b(".loop")

        p.label(".done")
        p.mov_imm(X9, JS_OUT_BASE); p.add(X0, X21, X9)
        p.ldr(X1, X19, JVS_OUT_LEN)
        p.strb_reg(WZR, X0, X1)
        p.epilogue([X19, X20, X21])
