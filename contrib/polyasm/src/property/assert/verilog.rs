//! The static checks of the Verilog lane, each read as one Always condition.
//!
//! Two checkers decide whether a body becomes hardware. Yosys (`read_verilog`
//! and `synth`) admits a Verilog module into the gate netlist an FPGA flow
//! places and an ASIC flow maps onto a cell library, and the Polytime Verilog
//! machine (`polytime-machine-verilog`) admits a PolyASM body into the module
//! it writes: one arm of a `case (pc)` per directive, an integer register
//! file of 64-bit words, one memory port and a return stack of 64 records
//! (`CALL_DEPTH`). The Verilog lane reads both, on every FPGA and ASIC alike,
//! since the machine writes one synthesizable module for either flow. Each
//! block below names one check, the checker that states it, and the bodies
//! on either side of the check: the holding sense for the bodies both
//! checkers admit and the contrary sense for the bodies one of them ends with
//! an error.
//!
//! The machine spells a loop as jumps between the arms of its `case (pc)`,
//! one arm a clock, so a loop of the body reaches Yosys as a state register
//! and never as a procedural loop. The return stack takes 64 frames for one
//! call chain, each frame one record of the machine.
//!
//! The blocks of this module state the units of the machine, and
//! [`machine`] holds each limit and each edge of the machine one step on
//! either side. Every other submodule carries one family of checks, gathered
//! from every file of the Yosys suite (`tests`) that checks it: the
//! designs of `simple`, which `autotest.sh` reads with `read_verilog
//! -noblackbox`, runs through `hierarchy; proc; opt -nodffe -nosdff; fsm;
//! opt; memory; opt -full -fine` and through `hierarchy; synth -run coarse;
//! techmap; opt; abc -dff`, and simulates against the source with Icarus
//! Verilog, and the `.ys` scripts of `verilog`, `various`, `proc` and the
//! other directories, each with the `sat`, `equiv`, `select` and `logger`
//! checks it runs. Each design stands rewritten as the Rust body the machine
//! turns into the same design, under the name the source gives it, and takes
//! the verdict Yosys and the machine give it: the holding sense for a design
//! Yosys synthesizes through every check its script runs and the machine
//! admits, and the contrary sense for a design either one ends with an error.
//! Under the cfg `polyasm_assert_pending` the crate compiles exactly where
//! every verdict of the analysis agrees with the two checkers, so a crate
//! compiled so states that the Always condition of the Verilog lane decides
//! each of these designs the way Yosys and the machine decide it.
//!
//! The default build holds every `breaks!` requirement, so a crate compiled
//! by default states that the analysis reads every design a checker ends as
//! `NotAlways` on each lane the requirement names: the safety half of the
//! specification stands checked in full there. A `holds!` requirement the
//! analysis reads as `Always` stands in the default build beside them, and a
//! `holds!` requirement the analysis leaves open stands in `pending!` of
//! [`ebpf`], per body and per lane, with the design and its doc as the
//! verdict spells them: `pending!` holds the requirement the way `holds!`
//! holds it in a build under the cfg `polyasm_assert_pending` alone, and
//! names the body in the default build. The requirement moves back into
//! `holds!` once the analysis reads it as `Always`.
//!
//! A design reads as Rust in one fixed way:
//!
//! - A module reads as one Rust function under the name of the module, a name
//!   in camel case read in snake case (`PassThrough` reads `pass_through`,
//!   `ref` reads `r#ref`). Its input ports read as the parameters, in the order
//!   the module lists them, and its output ports as the answer, a tuple in that
//!   order where the module has more than one; `clk` stands as the call itself.
//!   A run of ports of one width reads as an array, and a group of ports or of
//!   registers as a tuple, which keeps a body within seven parameters.
//! - A value of `N` bits reads as the narrowest unsigned integer of `N` bits or
//!   more (`bool` for a port of one bit, `u8`, `u16`, `u32`, `u64`, `u128`)
//!   holding the low `N` bits: the body masks each input at entry (`& 0xf` for
//!   four bits) and each answer whose operation carries past bit `N - 1`. A
//!   value of more than 128 bits reads as an array of `u64` words, the lowest
//!   word first.
//! - A `signed` value of `N` bits reads its low `N` bits as two's complement:
//!   the body moves them to the top of the integer and back through an
//!   arithmetic shift (`((s1 << 4).cast_signed() >> 4)` for four bits held in a
//!   `u8`), and a signed answer returns through `cast_unsigned`, masked to its
//!   `N` bits.
//! - An operator reads at the width and the signedness IEEE 1364-2005 (5.4,
//!   5.5) gives its expression: the widest operand and the target set the width
//!   of every context-determined operand, which extends with its sign where
//!   every operand of the expression is signed and with zeros where any operand
//!   is unsigned; a shift amount, an exponent, a concatenation member, a
//!   replication, a reduction, a logical operand and the two operands of a
//!   comparison, taken together, stand at their own width.
//! - Every operation wraps at its width (`wrapping_add`, `wrapping_sub`,
//!   `wrapping_mul`, `wrapping_neg`). A shift reads its amount unsigned, and a
//!   shift by the width or more answers zero, and the sign fill for `>>>` of a
//!   signed value (`checked_shl(..).unwrap_or(0)`). A power `a ** b` answers
//!   the product of `b` factors `a` at the width of `a`, 1 for `b == 0`, and
//!   for a negative signed `b` the value IEEE 1364-2005 Table 5-6 gives: 1 for
//!   `a == 1`, `±1` for `a == -1` by the parity of `b`, and 0 for every other
//!   `a`.
//! - A division or a remainder by zero answers `x`. Every `x` and `z` bit reads
//!   as zero, the value `setundef -zero` gives it
//!   (`checked_div(..).unwrap_or(0)`), and a value whose states a design
//!   compares (`===`, `!==`, `$countbits`, `$isunknown`, an equivalence under
//!   `-enable_undef`) reads as its ones, its `x` bits and its `z` bits, so `x
//!   === x` holds and `0 === x` fails.
//! - A continuous assignment, an `always @*` or `always_comb` process and a
//!   function read as straight Rust: a blocking assignment as a `let` or an
//!   assignment to a local, `if` as `if`, `case` as `match` (or as a chain of
//!   `if` where an item names a variable or a wider value), the first item that
//!   matches taking the branch, and `?:` as `if`.
//! - A clocked process (`always @(posedge clk)`) reads as one clock edge: the
//!   body takes, after the inputs, the values before the edge of the registers
//!   the process reads, and answers the values after the edge of the registers
//!   it writes, followed by the outputs; a nonblocking assignment reads the
//!   values before the edge and a blocking assignment the values it writes. A
//!   register the process writes on some paths alone keeps its value on the
//!   others, so the body takes it too.
//! - An `initial` block, the initial value of a declaration and a module whose
//!   ports are outputs alone read as constants of the body.
//! - A `for` loop or a `generate` loop whose bounds Yosys settles at
//!   elaboration reads as a `while` loop over the same index and bounds.
//! - An instance of a module reads as a call of the Rust function of that
//!   module, its parameters, `parameter` and `localparam`, as `const` items of
//!   the block under their own names.
//! - An immediate assertion a script proves (`assert` under `sat
//!   -prove-asserts`, the `chformal -lower` of it) reads as [`asserted`] on its
//!   condition: a call of [`ended`], the foreign function every Verilog checker
//!   ends, on the path where the condition fails, so the body holds exactly
//!   where the analysis rules that path out. The declaration of that foreign
//!   function carries the compiler identity `polyasm_verilog_ended`
//!   (`rustc_diagnostic_item`), the form `polyasm_ebpf_ended` takes on the eBPF
//!   lanes, so the analysis reads every call of it as the construct the Verilog
//!   lane ends. The equivalence of two modules (`equiv_make gold gate`,
//!   `equiv_simple`, `equiv_status -assert`) reads as [`asserted`] on the
//!   equality of every output the two answer for the same inputs, and a `sat
//!   -prove` of an output as [`asserted`] on its value.
//! - A design a script reads keeps the name of its script (`size_cast.ys` reads
//!   `size_cast`), its modules standing as Rust functions of the block under
//!   their own names, and a script that reads several designs under one name
//!   stands as one block per design. A design `autotest.sh` reads keeps the
//!   name of its module, and the name of its file where several files share the
//!   module name (`top`, `test`, `generic_sram_byte_en`), the name
//!   `autotest.sh` gives the run.
//! - A shell script that runs one design over a grid of macro values
//!   (`dynamic_range_lhs.sh`) reads as one body for each point of the grid,
//!   named after the values of its point the way the script prints them (`a=0
//!   s=1 l=-4 r=-7` reads `a0_s1_lm4_rm7`, `m` standing for a minus sign).
//! - A construct Yosys ends with an error wherever it stands (`else unique if`,
//!   a latch an `always_comb` process infers, a `$readmemb` of a missing file)
//!   reads as a call of [`ended`] at its place.
//! - The lane checks a design under `read_verilog`, `proc`, `synth` and the
//!   machine. A failure that comes from the tool configuration of a script
//!   rather than from the design (a liberty file, an ABC script, the cell or
//!   memory library of an architecture, a box the script hands `abc_new`, an
//!   option that turns a warning into an error: `-latches error`, `logger
//!   -werror`, `check -assert`, `read_verilog -specify`, `verific -import`
//!   without `-flatten`) reads outside the lane: the body takes the verdict the
//!   design gets under the flow of the lane, and its doc names the failure of
//!   the script.
//! - A design Yosys ends with an error at elaboration (`logger -expect error`)
//!   reads as the body that spells the same construct, the error standing in
//!   its doc, under the contrary sense. A construct Yosys ends as it parses the
//!   source (an end label beside a missing or other begin label, a declaration
//!   the language mode leaves out, a loop variable without its initial value)
//!   reads as a call of [`ended`] at the place of the construct, so the body
//!   reaches it on the path the source takes.
//! - A generate block, named or unnamed, reads as a Rust block, and each of its
//!   wires as a binding of that block, named with the path of its block
//!   (`genblk1[0].x` reads `genblk1_0_x`) where a name reaches into the block
//!   from outside it; a hierarchical name reads as the wire the scope rules of
//!   IEEE 1800-2017 23.8 and 27.6 resolve it to.
//! - A `select -assert-count` check reads the names elaboration gives, which a
//!   Rust body leaves out, so it stands in the doc of its block beside the
//!   count it finds.
//! - Several continuous drivers of one net resolve bit by bit as a `wire`
//!   resolves them: a bit every driver drives alike takes that value, and a bit
//!   the drivers drive apart reads `x`, zero (`wand` and `wor` nets take the
//!   conjunction and the disjunction of their drivers). A net nothing drives,
//!   an output nothing drives and an implicit net nothing drives read zero.
//! - An `inout` port reads as a parameter, the value the drivers outside the
//!   design put on the net, and as an answer, the value the design drives onto
//!   it, `z` reading zero; the design reads the net as its own value where it
//!   drives the net and as the outside value where it drives `z`.
//! - An escaped name (`\1dff`, `\q~`, `cl$k`) reads with each character an
//!   identifier leaves out as `_` and with `_` before a leading digit (`_1dff`,
//!   `q_`, `cl_k`), and a name Rust reserves reads as a raw identifier (`r#in`,
//!   `r#mod`).
//! - A preprocessor conditional reads as the branch its macros select at its
//!   place in the source, a macro as the text it expands to, an attribute, a
//!   delay, a `specify` block and a `specparam` as nothing, and a null
//!   statement as nothing.
//! - A cross-coupled pair of gate primitives (a latch built from `nand` gates)
//!   and a combinational loop of continuous assignments (`assign b = a | b`)
//!   read as one pass of the gates in the order of the source over the values
//!   of the loop before the pass, and a design of two clocks whose processes
//!   write disjoint registers reads as one edge of each clock, the processes of
//!   the rising edge before those of the falling edge.
//! - The output of a cell whose module the design leaves out (a `(* blackbox
//!   *)` module, a cell type Yosys leaves unknown) reads as an argument of the
//!   body, the value that cell answers, and a `cover` statement reads as
//!   nothing.
//! - A proof over clock edges (`sat -seq`, `sat -tempinduct`, an SBY job of
//!   `mode bmc`, a `sim` of several clocks) reads as the run of the design from
//!   the step the script fixes: the body takes for each input an array of one
//!   value per step, and for each register without an initial value its value
//!   at the first step, steps every register once a step in a `while` loop, and
//!   calls [`asserted`] at each step on each assertion that step checks; an
//!   assumption ends the run (`return`) at the first step where it fails. A
//!   concurrent assertion checks each attempt at the step where its sequence
//!   ends, and an attempt during which its `disable iff` condition holds drops
//!   out. A design a script reads once as written and once under a macro
//!   (`FAIL`) reads as one body for each, the second under the name of the
//!   first and the suffix `_fail`.
//! - A script that reads one module several times, under other parameter values
//!   (`chparam`, `hierarchy -chparam`), attributes (`setattr`) or options of
//!   its command, reads as one body for each run in the order of the script:
//!   the first run under the name of the module and each later run under that
//!   name and its ordinal (`sync_ram_sdp`, `sync_ram_sdp_2`), the doc of the
//!   block naming what each run sets.
//! - The processes of several clocks over one memory read as one edge of every
//!   clock together: each read takes the word before the edge, and the writes
//!   land in the order of the processes in the source.
//! - A script of `verific` reads its design through Verific (`verific -import`,
//!   `read -sv` and `read -vhdl` of a Yosys built with Verific) and takes the
//!   verdict its checks give it, a VHDL entity reading as a module.
//! - A generator that draws cells (`test_cell`) reads as one body for each cell
//!   type it draws, at the widest widths it draws, under the name of the cell
//!   without `$` (`$_AOI3_` reading `gate_aoi3`), and once more with signed
//!   operands (`_signed`) where the signedness changes the answer at those
//!   widths.
//! - A case pytest draws (`functional/rtlil_cells.py`) keeps its id, each `-`
//!   read as `_` and `S` and `U` in lower case (`add-16-32-48-S-S` reads
//!   `add_16_32_48_s_s`), and a parameter the seed of the run draws (the `LUT`
//!   of `$lut`) reads as the last argument of the body.
//! - A system task that prints (`$display`, `$displayh`) reads as the text it
//!   prints: the body writes the bytes of each line into the text the caller
//!   lends, through the formatting of `kernel/fmt.cc` that [`display`] states.
//! - A design whose outputs carry `x` by the rules of IEEE 1364-2005 (the
//!   VlogHammer designs of `vloghtb`) reads each value as its bits and its `x`
//!   bits, each operator carrying `x` the way IEEE 1364-2005 (5.1) carries it,
//!   and each `x` bit of an output as zero, the bit `miter -ignore_gold_x`
//!   leaves open and the bit the reference vectors mark as open.
//! - A module a pass of Yosys writes (`symfpu`) reads as the Rust port of the
//!   library the pass writes it through, each `$assert` cell the pass places
//!   reading as [`asserted`] where the script keeps the cells, and a script
//!   that runs `sat` once over the module alone and once over a design around
//!   it reads as one body that runs the two in the order of the script.
//!
//! The families, each with the directories, files and designs of `tests` it
//! gathers; a family whose name links to a submodule carries its designs
//! here:
//!
//! - [`machine`]: the limits and the edges of `polytime-machine-verilog`
//!   (`consts.rs`, `decode.rs`, `emit.rs`, `machine.rs`): `CALL_DEPTH`,
//!   `REGISTER_BITS`, `ADDRESS_BITS`, `DRIVEN_ADDRESS_BYTES`, the word widths,
//!   the units of the arithmetic rows, the shifts by the width and beyond, the
//!   division and the signed edges.
//! - [`combinational`]: the gates, operators, widths, signedness, casts,
//!   concatenations, part selects and constants of `simple/operators.v`,
//!   `simple/values.v`, `simple/signedexpr.v`, `simple/wreduce.v`,
//!   `simple/lesser_size_cast.sv`, `simple/asgn_binop.sv`, `simple/carryadd.v`,
//!   `simple/constpower.v`, `simple/constmuldivmod.v`, `simple/partsel.v`,
//!   `simple/rotate.v`, `simple/dynslice.v`, `simple/signed_full_slice.v`,
//!   `simple/sign_part_assign.v`, `simple/undef_eqx_nex.v`,
//!   `simple/graphtest.v`, `simple/wandwor.v`, `simple/verilog_primitives.v`,
//!   `simple/vloghammer.v`; `verilog/size_cast`, `verilog/unbased_unsized`,
//!   `verilog/unbased_unsized_tern`, `verilog/unbased_unsized_shift`,
//!   `verilog/unbased_unsized_whitebox`, `verilog/atom_type_signedness`,
//!   `verilog/int_types`, `verilog/port_int_types`, `verilog/param_int_types`,
//!   `verilog/incdec`, `verilog/asgn_expr`, `verilog/sbvector`,
//!   `verilog/absurd_width`, `verilog/absurd_width_const`,
//!   `verilog/reset_auto_counter`, `verilog/string-literals`,
//!   `verilog/dynamic_range_lhs`; `various/signext`,
//!   `various/port_sign_extend`, `various/countbits`, `various/constmsk_test`,
//!   `various/bug1710`, `various/bug1876`, `various/primitives`,
//!   `various/sformatf`, `various/constcomment`; the gate, buffer, negation,
//!   shift, reduction and expression designs of `hana` and the gate-level,
//!   parity and tutorial designs of `asicworld`;
//!   `verific/import_warning_operator`; the 254 VlogHammer designs
//!   `vloghtb/run-test.sh` reads from `vloghammer_tb.tar.bz2`.
//! - [`mux`]: the multiplexers and the `case` and `if` selections of
//!   `simple/muxtree.v`, `simple/case_expr_const.v`,
//!   `simple/case_expr_non_const.v`, `simple/case_expr_query.sv`,
//!   `simple/case_expr_extend.sv`, `simple/module_scope_case.v`,
//!   `simple/case_large.v`; `verilog/unique_if`, `verilog/unique_if_else`,
//!   `verilog/unique_if_else_begin`, `verilog/unique_if_enc`,
//!   `verilog/unique0_if_enc`, `verilog/priority_if_enc`,
//!   `verilog/unique_priority_case`, `verilog/unique_priority_if`,
//!   `verilog/unreachable_case_sign`; `various/muxpack`, `various/pmux2shiftx`;
//!   `proc/case_attr`, `proc/rmdead`, `proc/rmdead_case_x`, `proc/proc_rom`,
//!   `proc/bug5572`, `proc/clean_undef_case`; `verilog/bug5572`,
//!   `verilog/assign_to_reg`, `verilog/roundtrip_proc`; the selects and
//!   decoders of `hana` and the selects, decoders, encoders and ROM of
//!   `asicworld`; `verific/case`, `verific/range_case`.
//! - [`register`]: the flip-flops, resets, enables, initial values and latches
//!   of `simple/always01.v`, `simple/always02.v`, `simple/always03.v`,
//!   `simple/dff_different_styles.v`, `simple/dff_init.v`, `simple/process.v`,
//!   `simple/retime.v`; `verilog/const_arst`, `verilog/const_sr`,
//!   `verilog/always_comb_latch_*`, `verilog/always_comb_nolatch_*`;
//!   `proc/proc_dff`, `proc/proc_dlatch`, `proc/proc_latches`,
//!   `proc/yosys_latch`, `proc/bug_1268`, `proc/bug2619`, `proc/bug2656`,
//!   `proc/bug2962`, `proc/bug4712`, `proc/bug6243`; `verilog/past_signedness`,
//!   `verilog/issue4402`; `simple/aes_kexp128.v`; `various/bug1531`,
//!   `various/synth_latch_warning`, `various/svalways`,
//!   `various/reg_wire_error`, `various/async`; the processes of `hana` and the
//!   flip-flops, counters, shift registers, dividers, arbiter, CAM, switch
//!   fabric and UART of `asicworld`.
//! - [`state_machine`]: the state machines of `simple/fsm.v`,
//!   `simple/usb_phy_tests.v`, `simple/i2c_master_tests.v`,
//!   `simple/omsp_dbg_uart.v`, `simple/sincos.v`, `simple/subbytes.v`;
//!   `various/fsm-arst`, `various/fsm-undef-next`, `various/bug1781`; the state
//!   machines of `asicworld`; the shape `fsm/generate_mk.py` writes.
//! - [`generate`]: the elaboration loops, generate blocks and block labels of
//!   `simple/forgen01.v`, `simple/forgen02.v`, `simple/forloops.v`,
//!   `simple/generate.v`, `simple/genblk_*.v`, `simple/named_genblk.v`,
//!   `simple/nested_genblk_resolve.v`, `simple/loops.v`,
//!   `simple/local_loop_var.sv`, `simple/loop_prefix_case.v`,
//!   `simple/loop_var_shadow.v`, `simple/repwhile.v`;
//!   `verilog/genvar_loop_decl_*`, `verilog/genblk_*`,
//!   `verilog/unnamed_genblk`, `verilog/for_*`, `verilog/genfor_*`,
//!   `verilog/gen_block_end_label_*`, `verilog/block_labels`,
//!   `verilog/block_end_label_*`, `verilog/unnamed_block`;
//!   `various/gen_if_null`.
//! - [`function`]: the functions and tasks of `simple/func_*.v`,
//!   `simple/const_fold_func.v`, `simple/const_func_shadow.v`,
//!   `simple/task_func.v`, `simple/module_scope_func.v`; `verilog/fcall_smoke`,
//!   `verilog/func_*`, `verilog/void_func`, `verilog/automatic_lifetime`,
//!   `verilog/task_attr`, `verilog/package_task_func`; `various/const_func*`,
//!   `various/const_arg_loop`, `various/func_port_implied_dir`, `various/fib`,
//!   `various/fib_tern`, `various/attrib07_func_call`,
//!   `various/elab_sys_tasks`; `simple/string_format.v`.
//! - [`hierarchy`]: the instances, parameters, packages, interfaces and scopes
//!   of `simple/hierarchy.v`, `simple/hierdefparam.v`, `simple/paramods.v`,
//!   `simple/scopes.v`, `simple/module_scope.v`, `simple/implicit_ports.sv`,
//!   `simple/defvalue.sv`; `verilog/param_*` (`verilog/param_int_types`
//!   standing in [`combinational`]), `verilog/localparam_*`,
//!   `verilog/global_parameter`, `verilog/parameters_across_files`,
//!   `verilog/package_*` (`verilog/package_task_func` standing in
//!   [`function`]); `various/hierarchy*`, `various/chparam`,
//!   `various/logic_param_simple`, `various/bug3462`; `svinterfaces`;
//!   `verilog/issue5745`; `hana/test_simulation_vlib.v` over the cells of
//!   `hana/hana_vlib.v`; `verific/blackbox_empty`, `verific/blackbox`,
//!   `verific/blackbox_ql`, `verific/mixed_flist`.
//! - [`types`]: the typedefs, structs, unions, enumerations, casts and packed
//!   and unpacked arrays of SystemVerilog in `svtypes`, `verilog/typedef_*`,
//!   `verilog/struct_access`, `various/struct_access`, `various/param_struct`,
//!   `various/signed`, `various/rand_const`; `verific/bounds`,
//!   `verific/enum_values`.
//! - [`memory`]: the memories of `simple/memory.v`, `simple/mem2reg.v`,
//!   `simple/mem2reg_bounds_tern.v`, `simple/mem_arst.v`, `simple/arrays01.v`,
//!   `simple/arrays02.sv`, `simple/arraycells.v`,
//!   `simple/memwr_port_connection.sv`; the designs of `memories`, `memfile`
//!   and `check_mem`; `verilog/mem_bounds`; `various/memory_word_as_index`,
//!   `various/mem2reg`; `verific/memory_semantics`, `verific/rom_case`,
//!   `verific/ext_ramnet_err`.
//! - [`arithmetic`]: the adders, multipliers and trees of `arith_tree`,
//!   `alumacc`, `peepopt`, `simple/multiplier.v`, `simple/fiedler-cooley.v`.
//! - [`sharing`]: the resource sharing of `various/share_keep` and of the
//!   shapes `share/generate_mk.py` and `opt_share/generate_mk.py` write.
//! - [`optimization`]: the netlist rewrites of every script of `opt`
//!   (`opt_expr`, `opt_clean`, `opt_merge`, `opt_muxtree`, `opt_reduce`,
//!   `opt_dff`, `opt_share`, `opt_lut`, `opt_mem`, `opt_balance_tree`, `opt
//!   -hier`, `rmports`, `peepopt` and `memory_dff` over their designs) and of
//!   `various/wreduce`, `various/wreduce2`, `various/optbarriers`,
//!   `various/bufnorm_opt_clean`, `various/peepopt*`, `various/muxcover*`,
//!   `various/muxpack_wide_y`, `various/pmgen_reduce`,
//!   `various/celledges_shift`, `various/shregmap`, `various/deminout_unused`,
//!   `various/const_shift_empty_arg`, `various/dynamic_part_select`,
//!   `various/bug1496`, `various/bug2014`, `various/bug3515`, `various/bug3879`
//!   and `various/barrier_*` but `various/barrier_abc9`.
//! - [`netlist`]: the commands that rename, split, wrap, extract, count, check,
//!   compare and write the netlist, over the designs of `various/rename_*`,
//!   `various/autoname`, `various/splitnets`, `various/submod*`,
//!   `various/wrapcell`, `various/box_derive`, `various/keep_hierarchy`,
//!   `various/blackbox_wb`, `various/scopeinfo`, `various/json_*`,
//!   `various/rtlil_*`, `various/write_gzip`, `various/gzip_verilog`,
//!   `various/write_verilog_sv_reset`, `various/design*`, `various/stat*`,
//!   `various/check*`, `various/constant_drive_conflict`, `various/printattr`,
//!   `various/src`, `various/ltp_select`, `various/script`, `various/debugon`,
//!   `various/logger_*`, `various/const_cmdline*`, `various/tcl_apis`,
//!   `various/bug4082` and `various/bug4909`; the selections of `select`, the
//!   readers and writers of `rtlil`, `blif`, `aiger`, `write_verilog`, `cxxrtl`
//!   and `rpc`, and the commands of `bugpoint` and `sdc`;
//!   `verific/port_bus_order`.
//! - [`formal`]: the immediate and concurrent assertions, assumptions, miters
//!   and proofs of `sat` (`sat/grom.ys` and `sat/sim_counter.ys` standing in
//!   `simulation`), of the SBY jobs `sva/runtest.sh` writes for each design of
//!   `sva` and its `FAIL` variant, of `sva/*.ys`, of `verilog/sva-in-case-expr`
//!   and of the cells `smv/run-test.sh` draws; the equivalences, abstractions,
//!   cut points and formal backends of `various/equiv_*`, `various/abstract_*`,
//!   `various/cutpoint_*`, `various/chformal_*`,
//!   `various/formalff_declockgate`, `various/clk2fflogic_effects`,
//!   `various/btor_*`, `various/smt2_*`, `various/aiger*`, `various/xaiger`,
//!   `various/lcov` and `various/setundef*`; `verific/chformal`,
//!   `verific/clocking` and the `verific/sva_*` scripts.
//! - [`simulation`]: the flip-flops, latches and trace replays of `sim`, the
//!   simulations `sat/grom.ys` and `sat/sim_counter.ys` run, and the cells
//!   `xprop/generate_mk.py` writes for the comparison of the `x` propagation of
//!   `sim`, Icarus Verilog, `sat` and `opt_expr`; `various/sim_const`; the
//!   cells `functional/rtlil_cells.py` draws for the comparison of
//!   `write_functional_cxx` with `sim`; the core `picorv32` of
//!   `functional/picorv32.v` in the bench `functional/picorv32_tb.v`.
//! - [`display`]: the system tasks `$display`, `$displayh`, `$displayo` and
//!   `$displayb`, their formats and the text Yosys, `write_cxxrtl` and Icarus
//!   Verilog print for them, in `fmt/initial_display.v`,
//!   `fmt/always_display.v`, `fmt/roundtrip.v`, `fmt/always_full.v`,
//!   `fmt/always_comb.v` and `fmt/display_lm.v`.
//! - [`error`]: the declarations, expressions and names Yosys ends with an
//!   error, in `errors`, `verilog/conflict_*`, `verilog/asgn_expr_not_*` and
//!   `verilog/module_end_label`; `various/bug1745`,
//!   `various/integer_range_bad_syntax`, `various/integer_real_bad_syntax` and
//!   the designs of `various/signed` and `various/constcomment` Yosys ends; the
//!   `logger -expect error` scripts of a construct another family gathers stand
//!   in that family.
//! - [`preprocessor`]: the conditionals, macros, includes and lexical forms of
//!   `simple/ifdef_1.v`, `simple/ifdef_2.v`, `simple/macros.v`,
//!   `simple/macro_arg_spaces.sv`, `simple/macro_arg_surrounding_spaces.v`;
//!   `verilog/ifdef_*`, `verilog/include_self`, `verilog/local_include`,
//!   `verilog/macro_*`, `verilog/constparser_*`, `verilog/doubleslash`,
//!   `verilog/default_nettype_resetall`, `verilog/unmatched_*`;
//!   `various/sv_defines*`; `verific/setenv`.
//! - [`attribute`]: the attributes of `simple/attrib*.v`,
//!   `simple/localparam_attr.v`, `simple/param_attr.v`; `verilog/bug2037`.
//! - [`timing`]: the delays and `specify` blocks of `simple/specify.v`;
//!   `verilog/delay_mintypmax`, `verilog/delay_risefall`,
//!   `verilog/delay_time_scale`, `verilog/specify-ifnone`; `various/specify`,
//!   `various/bug1614`, `various/sta`, `various/timeest`.
//! - [`real`]: the real numbers of `realmath`, `simple/realexpr.v` and
//!   `simple/real_cond.v`; `verilog/real_bool_condition`; the binary32
//!   operators `symfpu` writes, under the 50 scripts of `symfpu/generate_mk.py`
//!   over `symfpu/edges.sv`.
//! - [`technology`]: the cell libraries and technology mappings of `techmap`,
//!   `lut`, `liberty`, `abc_new` and `simple_abc9`, and the memory libraries of
//!   `memlib` and `bram`, which map memories onto library cells; the LUT
//!   mappings of `various/abc9`, `various/barrier_abc9`,
//!   `various/ice40_mince_abc9` and the DSP map of `various/bug4865`.
//! - [`architecture`]: the synthesis scripts of each FPGA and ASIC target in
//!   `arch` (`synth_xilinx`, `synth_ice40`, `synth_ecp5`, `synth_gowin` and the
//!   others) over the designs of `arch/common` and of each target, the memory
//!   runs of `analogdevices/mem_gen.py` and `quicklogic/qlf_k6n10f/mem_gen.py`
//!   with the bench `mem_tb.v`, and the primitives they map onto.
//!
//! The generators `fsm/generate_mk.py`, `share/generate_mk.py`,
//! `opt_share/generate_mk.py` and `bram/generate_mk.py` write fresh designs
//! from a random seed on each run, so the suite holds their shape and the
//! seed of a run picks the design; a family reads the shape of such a
//! generator once for each operator it draws, at the widest width it
//! draws.

mod architecture;
mod arithmetic;
mod attribute;
mod combinational;
mod display;
mod error;
mod formal;
mod function;
mod generate;
mod hierarchy;
mod machine;
mod memory;
mod mux;
mod netlist;
mod optimization;
mod preprocessor;
mod real;
mod register;
mod sharing;
mod simulation;
mod state_machine;
mod technology;
mod timing;
mod types;

use super::{ebpf::pending, *};

unsafe extern "C" {
    /// A construct every checker of the Verilog lane ends wherever it stands:
    /// an assertion a design fails, and a design Yosys ends with an error.
    #[cfg_attr(
        target_abi = "polyasm",
        rustc_diagnostic_item = "polyasm_verilog_ended"
    )]
    safe fn polyasm_assert_verilog_ended() -> u64;
}

/// The construct every checker of the Verilog lane ends wherever it stands.
#[inline(always)]
fn ended() -> u64 {
    polyasm_assert_verilog_ended()
}

/// An immediate assertion a script proves: [`ended`] on the path where
/// `condition` fails.
#[inline(always)]
fn asserted(condition: bool) {
    if !condition {
        ended();
    }
}

/// The low `width` bits of `value`, the value a vector of `width` bits holds,
/// for a `width` from 1 to 64.
#[inline(always)]
fn low(value: u64, width: u32) -> u64 {
    value & u64::MAX.wrapping_shr(64_u32.wrapping_sub(width))
}

/// The low `width` bits of `value` read as two's complement and extended with
/// their sign into 64 bits, the value a `signed` vector of `width` bits holds
/// in a wider context, for a `width` from 1 to 64.
#[inline(always)]
fn sext(value: u64, width: u32) -> u64 {
    let shift = 64_u32.wrapping_sub(width);
    value
        .wrapping_shl(shift)
        .cast_signed()
        .wrapping_shr(shift)
        .cast_unsigned()
}

/// The operators of the register transfer level. Yosys synthesizes the
/// arithmetic, bitwise, shift, comparison and conditional operators, the
/// division and remainder by a runtime divisor among them, and the machine
/// spells each one as one directive (`Xadd`, `Xsub`, `Xmul`, `XDiv`, `XRem`,
/// the shifts, the comparisons and the select). A concatenation and a part
/// select spell a shift and a mask.
const _: () = {
    #[inline(never)]
    fn arithmetic(lhs: u32, rhs: u32) -> u32 {
        lhs.wrapping_add(rhs).wrapping_sub(3).wrapping_mul(5)
            ^ (lhs & rhs)
            ^ (lhs | 9)
    }

    #[inline(never)]
    fn double(lhs: u64, rhs: u64) -> u64 {
        lhs.wrapping_mul(rhs) ^ lhs.wrapping_add(rhs)
    }

    #[inline(never)]
    fn signed(lhs: i32, rhs: i32) -> i32 {
        if lhs < rhs {
            lhs >> 3
        } else {
            rhs.wrapping_neg()
        }
    }

    #[inline(never)]
    fn ratio(lhs: u32, rhs: u32) -> u32 {
        lhs.checked_div(rhs).unwrap_or(0) ^ lhs.checked_rem(rhs).unwrap_or(0)
    }

    #[inline(never)]
    fn concatenate(high: u16, low: u16) -> u32 {
        (u32::from(high) << 16) | u32::from(low)
    }

    #[inline(never)]
    fn part(value: u32) -> u8 {
        (value >> 8) as u8
    }

    #[inline(never)]
    fn reduce(value: u32) -> bool {
        value != 0 && value != u32::MAX
    }

    holds!(
        arithmetic, double, signed, ratio, concatenate, part, reduce
        => [Verilog]
    );
};

/// The products. The machine multiplies within one 64-bit word (`Xmul64`):
/// a product of two 32-bit values checked for overflow widens into that word,
/// and a 64-bit product checked for overflow asks for the widening multiply
/// and a 128-bit product for the multiply-high unit, which the machine ends
/// (`this Verilog design has no Xwidemul64U unit`, `this Verilog design has
/// no XMulHi64U unit`).
const _: () = {
    #[inline(never)]
    fn narrow(lhs: u32, rhs: u32) -> u32 {
        lhs.checked_mul(rhs).unwrap_or(u32::MAX)
    }

    #[inline(never)]
    fn word(lhs: u64, rhs: u64) -> u64 {
        lhs.wrapping_mul(rhs)
    }

    #[inline(never)]
    fn checked(lhs: u64, rhs: u64) -> u64 {
        lhs.checked_mul(rhs).unwrap_or(u64::MAX)
    }

    #[inline(never)]
    fn wide(lhs: u128, rhs: u128) -> u128 {
        lhs.wrapping_mul(rhs)
    }

    holds!(narrow, word => [Verilog]);
    breaks!(checked, wide => [Verilog]);
};

/// Real numbers. Yosys ends a real variable (`syntax error, unexpected
/// TOK_REAL`), and the machine carries no floating-point unit (`this Verilog
/// design has no FConst32 unit`).
const _: () = {
    #[inline(never)]
    fn scale(value: f32) -> f32 {
        value * 2.5
    }

    #[inline(never)]
    fn compare(value: f64) -> bool {
        value > 0.0
    }

    #[inline(never)]
    fn convert(value: u32) -> f32 {
        value as f32
    }

    breaks!(scale, compare, convert => [Verilog]);
};

/// Loops. Yosys ends a procedural loop whose count stays open at
/// elaboration (`2nd expression of procedural for-loop is not constant!`,
/// `While loops are only allowed in constant functions!`) and synthesizes a
/// state register that advances once a clock. The machine spells every loop
/// as that state register, so a loop over a runtime count and an endless loop
/// hold the Verilog lane. The clock count of a loop follows its iterations,
/// so every loop leaves Static Clock, and a body of straight operators holds
/// one fixed clock count.
const _: () = {
    #[inline(never)]
    fn straight(value: u32) -> u32 {
        (value ^ 0x5A) & 0xFF | 1
    }

    #[inline(never)]
    fn count(limit: u32) -> u32 {
        let mut index = 0;
        while index < limit {
            index = index.wrapping_add(1);
        }
        index
    }

    #[inline(never)]
    fn bounded() -> u32 {
        let mut sum = 0_u32;
        let mut index = 0_u32;
        while index < 16 {
            sum = sum.wrapping_add(index);
            index = index.wrapping_add(1);
        }
        sum
    }

    #[inline(never)]
    fn spin() -> ! {
        loop {}
    }

    holds!(straight => [StaticClock, Verilog]);
    holds!(count, bounded, spin => [Verilog]);
    breaks!(count, bounded, spin => [StaticClock]);
};

/// Calls. Yosys ends a recursive function over a runtime argument (`Deep
/// recursion in AST simplifier`), the machine ends a call through a register
/// (`this Verilog design has no CallIndirect call stack`) and a call of a
/// function outside the image (`no host call`), and Yosys ends the import of
/// a foreign function (`import "DPI-C"`, `syntax error`).
const _: () = {
    #[inline(never)]
    fn descend(depth: u32) -> u32 {
        if depth == 0 {
            0
        } else {
            descend(depth.wrapping_sub(1))
        }
    }

    #[inline(never)]
    fn twice(value: u32) -> u32 {
        value.wrapping_mul(2)
    }

    #[inline(never)]
    fn indirect(value: u32) -> u32 {
        let function: fn(u32) -> u32 = twice;
        function(value)
    }

    unsafe extern "C" {
        safe fn polyasm_assert_verilog_foreign(value: u32) -> u32;
    }

    #[inline(never)]
    fn foreign(value: u32) -> u32 {
        polyasm_assert_verilog_foreign(value)
    }

    #[inline(never)]
    fn local(value: u32) -> u32 {
        twice(value) ^ 1
    }

    holds!(local => [Verilog]);
    breaks!(descend, indirect, foreign => [Verilog]);
};

/// The return stack. The machine holds 64 records for one call chain
/// (`reg [ALEN-1:0] return_record [0:CALL_DEPTH-1]`) and ends a deeper call
/// (`a call reached deeper than 64 records`).
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro chain($($name:ident => $next:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(value: u32) -> u32 {
                $next(value ^ 1)
            }
        )+
    }

    #[inline(never)]
    fn frame0(value: u32) -> u32 {
        value
    }

    chain!(
        frame1 => frame0, frame2 => frame1, frame3 => frame2,
        frame4 => frame3, frame5 => frame4, frame6 => frame5,
        frame7 => frame6, frame8 => frame7, frame9 => frame8,
        frame10 => frame9, frame11 => frame10, frame12 => frame11,
        frame13 => frame12, frame14 => frame13, frame15 => frame14,
        frame16 => frame15, frame17 => frame16, frame18 => frame17,
        frame19 => frame18, frame20 => frame19, frame21 => frame20,
        frame22 => frame21, frame23 => frame22, frame24 => frame23,
        frame25 => frame24, frame26 => frame25, frame27 => frame26,
        frame28 => frame27, frame29 => frame28, frame30 => frame29,
        frame31 => frame30, frame32 => frame31, frame33 => frame32,
        frame34 => frame33, frame35 => frame34, frame36 => frame35,
        frame37 => frame36, frame38 => frame37, frame39 => frame38,
        frame40 => frame39, frame41 => frame40, frame42 => frame41,
        frame43 => frame42, frame44 => frame43, frame45 => frame44,
        frame46 => frame45, frame47 => frame46, frame48 => frame47,
        frame49 => frame48, frame50 => frame49, frame51 => frame50,
        frame52 => frame51, frame53 => frame52, frame54 => frame53,
        frame55 => frame54, frame56 => frame55, frame57 => frame56,
        frame58 => frame57, frame59 => frame58, frame60 => frame59,
        frame61 => frame60, frame62 => frame61, frame63 => frame62,
        frame64 => frame63,
    );

    // `frame63` runs 64 frames and `frame64` 65.
    holds!(frame63 => [Verilog]);
    breaks!(frame64 => [Verilog]);
};

/// Memory. The lane establishes each access at compile time: a local array
/// and an array of fixed length the caller lends hold the lane, each read and
/// write within a fixed extent the machine reaches through its one memory
/// port. A slice brings its length at run time, so a read of a slice leaves
/// the lane, through the bounds check the body states and through the Rust
/// bounds check alike, and a heap allocation calls an allocator outside the
/// image.
const _: () = {
    #[inline(never)]
    fn table(value: u8) -> u8 {
        let mut bytes = [0_u8; 16];
        bytes[3] = value;
        bytes[7] = value ^ 0x5A;
        bytes[3] ^ bytes[7]
    }

    #[inline(never)]
    fn lent(memory: &[u8; 16]) -> u8 {
        memory[3] ^ memory[12]
    }

    #[inline(never)]
    fn checked(memory: &[u8]) -> u16 {
        match memory.get(..2) {
            Some(word) => u16::from_le_bytes([word[0], word[1]]),
            None => 0,
        }
    }

    #[inline(never)]
    fn unchecked(memory: &[u8]) -> u8 {
        memory[12]
    }

    #[inline(never)]
    fn boxed(value: u32) -> u32 {
        *::alloc::boxed::Box::new(value)
    }

    holds!(table, lent => [Verilog]);
    breaks!(checked, unchecked, boxed => [Verilog]);
};
