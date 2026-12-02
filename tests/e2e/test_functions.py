"""Function-level procedures."""

import json

from harness import E2ETest, FIXTURE32, SYM, hx


class Functions(E2ETest):

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True)
        self.f = ("--file", self.program)

    def test_function_definition_from_source_skips_the_hidden_return_pointer(self):
        # A __thiscall function returning a 32-byte struct has two auto
        # parameters: `this` and __return_storage_ptr__. Only `this` belongs
        # in the function definition; the other follows from the return type.
        entry = hx(SYM["mkbig"])
        self.ok("datatype", "create", *self.f, "--name", "big",
                "--definition", "struct big { long a; long b; long c; long d; };")
        self.ok("function", "apply-signature", *self.f, "--address", entry, "--signature", "big mkbig(long v)")
        self.ok("function", "update", *self.f, "--address", entry, "--calling-convention", "__thiscall")
        shown = self.ok("function", "show", *self.f, "--address", entry).text
        self.assertIn("__return_storage_ptr__", shown)
        self.assertIn("this", shown)

        self.ok("function", "create-definition", *self.f, "--address", entry)
        out = self.ok("datatype", "show", *self.f, "--path", "/mkbig", "--json").out
        detail = json.loads(out)
        detail = detail.get("detail", detail)
        self.assertEqual([p["name"] for p in detail["parameters"]], ["this", "v"])
        self.assertEqual(detail["returnType"], "big")
        self.assertEqual(detail["callingConvention"], "__thiscall")

    def test_switch_analysis(self):
        self.ok("analysis", "decompiler-switch", *self.f, "--address", hx(SYM["sw"]), "--timeout", "60")
        rows = self.listing(self.program, SYM["sw"], SYM["sw"] + 0x60)
        self.assertTrue(any(r["label"].startswith("caseD_") for r in rows), [r["label"] for r in rows])
        self.fails("analysis", "decompiler-switch", *self.f, "--address", hx(SYM["g_blob"]), "--timeout", "60",
                   mentions="No function")

    def test_comment_and_return_type_need_a_function(self):
        # Ghidra's commands return true when there is no function there.
        nowhere = hx(SYM["g_blob"])
        self.fails("function", "set-repeatable-comment", *self.f, "--address", nowhere, "--comment", "x")
        self.fails("function", "set-return-type", *self.f, "--address", nowhere, "--data-type", "int")

    def test_tags(self):
        entry = hx(SYM["twice"])
        self.ok("function", "tag", "create", *self.f, "--name", "hot", "--comment", "c")
        self.ok("function", "tag", "add", *self.f, "--address", entry, "--tag", "hot")
        # Deleting a tag that does not exist is an error, not a silent success.
        self.fails("function", "tag", "delete", *self.f, "--name", "no-such-tag")
        # An unknown field used to be treated as "rename the tag".
        self.fails("function", "tag", "change", *self.f, "--tag-name", "hot", "--value", "oops",
                   "--field", "coment")
        self.ok("function", "tag", "change", *self.f, "--tag-name", "hot", "--value", "described",
                "--field", "comment")

    def test_decompile_and_disassemble(self):
        code = self.ok("function", "decompile", *self.f, "--function", "twice").out
        self.assertEqual(code.count("helper("), 3)
        asm = self.ok("function", "disassemble", *self.f, "--function", "twice").out
        self.assertEqual(asm.count("CALL"), 3)

    def test_find_by_address_is_an_exact_entry_lookup(self):
        entry, inside = SYM["twice"], SYM["twice"] + 4
        find = ("function", "find", *self.f, "--query")
        self.assertEqual(self.ok(*find, hx(entry), "--address").out.split(), [hx(entry)[2:].zfill(8), "twice"])
        # An address inside twice() is not "twice": it used to be reported as a hit.
        miss = self.fails(*find, hx(inside), "--address", mentions="No function at")
        self.assertEqual(miss.out, "")
        self.assertIn("inside twice", miss.err)
        self.assertEqual(self.ok(*find, hx(inside)).out, "")
        self.assertEqual(self.ok(*find, hx(inside), "--containing").out.split()[1], "twice")
        self.fails(*find, hx(SYM["g_blob"]), "--containing", mentions="No function contains")
        self.fails(*find, hx(SYM["g_blob"]), "--address", mentions="No function at")

    def test_decompiler_variable_rename(self):
        code = self.ok("function", "decompile", *self.f, "--function", "helper").out
        self.assertIn("param_1", code)
        self.ok("function", "variable", "set-decompiler-name", *self.f, "--address", hx(SYM["helper"]),
                "--decompiler-name", "param_1", "--name", "count")
        code = self.ok("function", "decompile", *self.f, "--function", "helper").out
        self.assertIn("count", code)
        self.assertNotIn("param_1", code)


class DecompilerOnlyVariables(E2ETest):
    """Names that exist only in the decompiler output (iVar1, ...) can be renamed, and stay renamed."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True)
        self.f = ("--file", self.program)
        self.at = ("--address", hx(SYM["twice"]))

    def code(self):
        return self.ok("function", "decompile", *self.f, "--function", "twice").out

    def test_a_temporary_is_renamed_and_the_name_persists(self):
        self.assertIn("iVar2 = helper(", self.code())
        self.ok("function", "variable", "set-decompiler-name", *self.f, *self.at,
                "--decompiler-name", "iVar2", "--name", "second")
        self.assertIn("second = helper(", self.code())
        # Another edit and another decompile later it is still there.
        self.ok("function", "variable", "set-decompiler-name", *self.f, *self.at,
                "--decompiler-name", "iVar1", "--name", "first")
        code = self.code()
        self.assertIn("first = helper(", code)
        self.assertIn("second = helper(", code)

    def test_set_name_points_at_the_verb_that_works(self):
        r = self.fails("function", "variable", "set-name", *self.f, *self.at,
                       "--old-name", "iVar1", "--new-name", "first", mentions="Variable not found")
        self.assertIn("function variable set-decompiler-name --address %08x --decompiler-name iVar1 --name first"
                      % SYM["twice"], r.text)
        self.assertNotIn("add-register", r.text)

    def test_an_unknown_name_lists_the_real_ones(self):
        r = self.fails("function", "variable", "set-decompiler-name", *self.f, *self.at,
                       "--decompiler-name", "nope", "--name", "x", mentions="not found")
        self.assertIn("iVar1", r.text)


class SplitOutVariable(E2ETest):
    """`function variable split-out`: one value of a merged decompiler variable gets its own name."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True, fixture=FIXTURE32)
        self.f = ("--file", self.program)
        entry = self.ok("function", "find", *self.f, "--query", "caller", "--name").out.split()[0]
        self.at = ("--address", "0x" + entry)
        self.var = ("function", "variable")

    def merged(self, *args):
        out = self.ok(*self.var, "merged-values", *self.f, *self.at, "--json", *args).out
        return {v["name"]: v for v in json.loads(out)["variables"]}

    def code(self):
        return self.ok("function", "decompile", *self.f, "--function", "caller").out

    def result_of_one(self):
        """(variable name, address of the CALL) whose value is the result of one()."""
        self.assertIn("iVar1 = one(param_1);", self.code())
        sites = json.loads(self.ok("stack", "call-sites", *self.f, "--function", "caller", "--json").out)["sites"]
        return "iVar1", "0x" + sites[0]["address"]

    def test_lists_the_values_of_merged_variables_only(self):
        merged = self.merged()
        self.assertIn("iVar1", merged)
        self.assertNotIn("param_1", merged)
        self.assertTrue(merged["iVar1"]["splittable"])
        self.assertGreaterEqual(len(merged["iVar1"]["groups"]), 2)
        everything = self.merged("--all")
        self.assertEqual((everything["param_1"]["kind"], everything["param_1"]["splittable"]), ("parameter", False))
        self.assertIn("one value", everything["param_1"]["whyNot"])
        self.assertIn("cannot split a parameter", everything["param_1"]["whyNot"])
        # A function with nothing to split says so instead of printing nothing.
        one = "0x" + self.ok("function", "find", *self.f, "--query", "one", "--name").out.split()[0]
        r = self.ok(*self.var, "merged-values", *self.f, "--address", one)
        self.assertEqual(r.out, "")
        self.assertIn("nothing to split", r.err)
        self.ok(*self.var, "merged-values", *self.f, *self.at, password=None)

    def test_split_out_names_one_value_and_persists(self):
        name, call = self.result_of_one()
        r = self.ok(*self.var, "split-out", *self.f, *self.at, "--decompiler-name", name, "--at", call,
                    "--name", "first")
        self.assertRegex(r.out, r"^split first out of iVar1: int first  \(EAX:4\)")
        self.assertIn("renumbered", r.err)
        code = self.code()
        self.assertIn("first = one(param_1);", code)
        self.assertIn("int first;", code)
        # The value it was merged with is still there, under a generated name.
        self.assertRegex(code, r"iVar\d = first \+ iVar\d;")
        # A later edit and decompile keep the split.
        self.ok("comment", "plate", "set", *self.f, *self.at, "--text", "x")
        self.assertIn("first = one(param_1);", self.code())

    def test_refusals_change_nothing(self):
        name, call = self.result_of_one()
        before = self.code()
        split = (*self.var, "split-out", *self.f, *self.at)
        self.fails(*split, "--decompiler-name", "param_1", "--at", call, "--name", "x", mentions="cannot be split")
        r = self.fails(*split, "--decompiler-name", name, "--at", self.at[1], "--name", "x",
                       mentions="No value of 'iVar1' is written or read at")
        self.assertIn("Values of 'iVar1': #", r.text)
        self.fails(*split, "--decompiler-name", "nope", "--at", call, "--name", "x",
                   mentions="Decompiler display names")
        self.fails(*split, "--decompiler-name", name, "--at", call, "--name", "param_1", mentions="already")
        self.fails(*split, "--decompiler-name", name, "--at", call, "--name", name, mentions="name of its own")
        self.fails(*split, "--decompiler-name", name, "--at", "0x8049000", "--name", "x", mentions="is not inside")
        self.fails(*split, "--decompiler-name", name, "--at", call, "--name", "x", password=None,
                   mentions="password")
        self.assertEqual(self.code(), before)


class MergeFunctions(E2ETest):
    """A procedure cut in two: `function merge`, and the label a deleted function leaves behind."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True, fixture=FIXTURE32)
        self.f = ("--file", self.program)
        self.stub = self.entry("caller")
        # A class member with a signature, then cut after its first call.
        self.ok("namespace", "create-class", *self.f, "--parent", "/", "--name", "K")
        self.ok("function", "set-class-association", *self.f, "--address", self.stub, "--class", "/K")
        self.ok("function", "update", *self.f, "--address", self.stub, "--calling-convention", "__thiscall",
                "--return-type", "int", "--parameter", "v=int")
        ins = json.loads(self.ok("function", "disassemble", *self.f, "--address", self.stub, "--json").out)
        self.whole = len(ins["instructions"])
        self.rest = "0x" + ins["instructions"][5]["address"]
        self.ok("function", "create", *self.f, "--address", self.rest)

    def entry(self, name):
        return "0x" + self.ok("function", "find", *self.f, "--query", name, "--name").out.split()[0]

    def shown(self, address=None):
        return json.loads(self.ok("function", "show", *self.f, "--address", address or self.stub, "--json").out)

    def instructions(self, address=None):
        out = self.ok("function", "disassemble", *self.f, "--address", address or self.stub, "--json").out
        return json.loads(out)["count"]

    def test_merge_keeps_the_function_and_gives_it_the_whole_body(self):
        self.assertEqual(self.instructions(), 5)
        r = self.ok("function", "merge", *self.f, "--address", self.rest, "--into", self.stub)
        self.assertRegex(r.out, r"^K::caller @ \w+: absorbed FUN_\w+ @ \w+\n body: 12 -> 79 byte")
        self.assertNotIn("WARN", r.err)
        self.assertEqual(self.instructions(), self.whole)
        shown = self.shown()
        self.assertEqual((shown["name"], shown["namespace"], shown["callingConvention"], shown["returnType"]),
                         ("caller", "/K", "__thiscall", "int"))
        self.assertEqual([(p["name"], p["dataType"]) for p in shown["parameters"]], [("this", "K *"), ("v", "int")])
        self.fails("function", "show", *self.f, "--address", self.rest, mentions="No function at")

    def test_the_wrong_way_round_and_other_misses_change_nothing(self):
        merge = ("function", "merge", *self.f)
        r = self.fails(*merge, "--address", self.stub, "--into", self.rest, mentions="Nothing was merged")
        self.assertIn("runs FIRST", r.text)
        self.fails(*merge, "--address", self.stub, "--into", self.stub, mentions="same function")
        self.fails(*merge, "--address", self.rest, "--into", "0x" + "%x" % (int(self.stub, 16) + 1),
                   mentions="No function at")
        # Unrelated functions: the flow of add3 never reaches one.
        self.fails(*merge, "--address", self.entry("one"), "--into", self.entry("add3"),
                   mentions="does not run on into")
        self.fails(*merge, "--address", self.rest, "--into", self.stub, password=None, mentions="password")
        self.assertEqual(self.instructions(), 5)
        self.assertEqual(self.shown(self.rest)["entryPoint"], self.rest[2:])
        self.assertEqual(self.shown()["namespace"], "/K")
        self.assertEqual(self.shown(self.entry("one"))["name"], "one")

    def test_what_goes_with_the_absorbed_function_is_reported(self):
        # tail ends in a jump to one, which is also called from elsewhere.
        tail, one = self.entry("tail"), self.entry("one")
        self.ok("function", "update", *self.f, "--address", one, "--calling-convention", "__cdecl",
                "--return-type", "int", "--parameter", "a=int")
        parts = self.instructions(tail) + self.instructions(one)
        r = self.ok("function", "merge", *self.f, "--address", one, "--into", tail)
        self.assertIn("label kept at %s: one" % one[2:], r.out)
        self.assertIn("tail call(s) made plain jumps again at: ", r.out)
        self.assertEqual(self.instructions(tail), parts)
        self.assertIn("its signature `int __cdecl one(int a)`", r.err)
        self.assertRegex(r.err, r"\d+ call\(s\) still target %s" % one[2:])
        self.assertIn("one", self.ok("memory", "get-label", *self.f, "--address", one).out)

    def test_delete_says_that_the_name_stays_and_create_takes_it_back(self):
        self.ok("function", "delete", *self.f, "--address", self.rest)
        r = self.ok("function", "delete", *self.f, "--address", self.stub)
        self.assertIn("as the label K::caller", r.err)
        r = self.ok("function", "create", *self.f, "--address", self.stub)
        self.assertNotIn("WARN", r.err)
        shown = self.shown()
        self.assertEqual((shown["name"], shown["namespace"]), ("caller", "/K"))
        self.assertEqual(self.instructions(), self.whole)

    def test_a_leftover_label_no_longer_blocks_the_move_into_its_namespace(self):
        for verb in (("set-class-association", "--class", "/K"),
                     ("set-namespace", "--namespace", "/K", "--name", "caller")):
            self.ok("function", "delete", *self.f, "--address", self.stub)
            r = self.ok("function", "create", *self.f, "--address", self.stub, "--name", "caller")
            self.assertIn("a label K::caller is at this address too", r.err)
            self.assertIn("function set-namespace", r.err)
            self.assertEqual(self.shown()["namespace"], "/")
            r = self.ok("function", verb[0], *self.f, "--address", self.stub, *verb[1:])
            self.assertIn("label K::caller at this address was replaced", r.err)
            self.assertEqual(self.shown()["namespace"], "/K")
            labels = self.ok("memory", "get-label", *self.f, "--address", self.stub)
            self.assertNotIn("label(s) total", labels.err)


class UndefinedCode(E2ETest):
    """Code that nothing has disassembled yet: `function create` and `memory disassemble`."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True)
        self.f = ("--file", self.program)
        self.entry, self.end = SYM["helper"], SYM["twice"]
        # Put helper() back to raw bytes, as if analysis had never reached it.
        self.ok("function", "delete", *self.f, "--address", hx(self.entry))
        self.undefine(self.program, self.entry, self.end)
        self.assertEqual({r["kind"] for r in self.listing(self.program, self.entry, self.end)}, {"undefined"})

    def instructions(self):
        return [r for r in self.listing(self.program, self.entry, self.end) if r["kind"] == "instruction"]

    def test_function_create_disassembles_an_undefined_entry(self):
        # Ghidra's command alone makes a one-byte function with no instructions.
        made = self.ok("function", "create", *self.f, "--address", hx(self.entry), "--name", "helper2")
        self.assertRegex(made.err, r"disassembled [1-9]\d* instruction")
        asm = self.ok("function", "disassemble", *self.f, "--function", "helper2").out
        self.assertIn("RET", asm)
        self.assertGreater(len(asm.splitlines()), 3)

    def test_function_create_inside_an_instruction_fails_and_leaves_no_function(self):
        rows = [r for r in self.listing(self.program, self.end, self.end + 16) if r["kind"] == "instruction"]
        longer = next(r for r in rows if len(r["bytes"]) > 2)
        inside = hx(int(longer["address"], 16) + 1)
        r = self.fails("function", "create", *self.f, "--address", inside, mentions="No function was created")
        self.assertIn("inside the instruction at " + longer["address"], r.text)
        self.fails("function", "show", *self.f, "--address", inside)

    def test_the_decompile_miss_points_at_commands_that_decode_bytes(self):
        r = self.fails("function", "decompile", *self.f, "--function", hx(self.entry), mentions="undefined")
        self.assertIn("function create", r.text)
        self.assertIn("memory disassemble --file", r.text)
        self.assertNotIn("function disassemble", r.text)
        self.assertNotIn("function rename", r.text)

    def test_function_create_on_data_fails_and_leaves_no_function(self):
        blob = hx(SYM["g_blob"])
        self.fails("function", "create", *self.f, "--address", blob, mentions="defined data")
        self.fails("function", "show", *self.f, "--address", blob)

    def test_function_create_on_code_does_not_report_disassembly(self):
        self.ok("memory", "disassemble", *self.f, "--address", hx(self.entry))
        made = self.ok("function", "create", *self.f, "--address", hx(self.entry))
        self.assertNotIn("disassembled", made.err)

    def test_disassemble_range_decodes_without_creating_a_function(self):
        rng = "%s:%s" % (hx(self.entry), hx(self.end))
        done = self.ok("memory", "disassemble", *self.f, "--address-set", rng)
        self.assertRegex(done.err, r"disassembled [1-9]\d* instruction")
        self.assertTrue(done.out.strip())
        self.assertGreater(len(self.instructions()), 3)
        self.fails("function", "show", *self.f, "--address", hx(self.entry))
        # Nothing is left to do the second time, and that is not an error.
        self.assertIn("disassembled 0 instruction", self.ok("memory", "disassemble", *self.f,
                                                            "--address-set", rng).err)

    def test_restricted_single_address_is_one_instruction(self):
        self.ok("memory", "disassemble", *self.f, "--address", hx(self.entry), "--restricted")
        self.assertEqual(len(self.instructions()), 1)

    def test_disassemble_refuses_data_and_unmapped_addresses(self):
        self.fails("memory", "disassemble", *self.f, "--address", hx(SYM["g_blob"]), mentions="defined data")
        self.fails("memory", "disassemble", *self.f, "--address", "0xdead0000", mentions="not in memory")
        self.fails("memory", "disassemble", *self.f)


class EmptyFunction(E2ETest):
    """A function object whose entry was never disassembled."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True)
        self.f = ("--file", self.program)
        self.entry, self.end = SYM["helper"], SYM["twice"]
        self.at = ("--address", hx(self.entry))
        # Reproduce the broken state: Ghidra allows the code under a function
        # to be cleared, which leaves the function with no instructions.
        self.ok("function", "apply-signature", *self.f, *self.at, "--signature", "int helper(int count)")
        self.undefine(self.program, self.entry, self.end)
        empty = self.ok("function", "disassemble", *self.f, "--function", "helper")
        self.assertEqual(empty.out.strip(), "")
        self.assertIn("has no instructions", empty.err)

    def test_decompiler_still_shows_code(self):
        self.assertIn("count", self.ok("function", "decompile", *self.f, "--function", "helper").out)

    def test_analyses_refuse_instead_of_reporting_success(self):
        for verb in (["analysis", "purge"], ["analysis", "stack"], ["analysis", "decompiler-convention"]):
            with self.subTest(verb=verb):
                extra = ["--timeout", "60"] if verb[1].startswith("decompiler") else []
                self.fails(*verb, *self.f, *self.at, *extra, mentions="no instructions")

    def test_a_range_with_other_functions_warns_about_the_empty_one(self):
        rng = "%s:%s" % (hx(self.entry), hx(SYM["twice"] + 1))
        done = self.ok("analysis", "stack", *self.f, "--address-set", rng)
        self.assertIn("1 of 2 function(s) have no instructions", done.err)
        self.assertIn("helper", done.err)

    def test_no_function_in_the_range_is_an_error(self):
        self.fails("analysis", "purge", *self.f, "--address", hx(SYM["g_blob"]), mentions="No function")

    def test_function_create_repairs_and_keeps_the_signature(self):
        fixed = self.ok("function", "create", *self.f, *self.at)
        self.assertIn("body rebuilt", fixed.err)
        asm = self.ok("function", "disassemble", *self.f, "--function", "helper")
        self.assertIn("RET", asm.out)
        self.assertNotIn("no instructions", asm.err)
        self.assertIn("count : int", self.ok("function", "show", *self.f, *self.at).text)
        # With a body the analyses run, and twice() is seen calling helper again.
        self.ok("analysis", "stack", *self.f, *self.at)
        self.assertNotIn("body rebuilt", self.ok("function", "create", *self.f, *self.at).err)


class CallSites(E2ETest):
    """`stack call-sites`: what the decompiler is told and what it recovers, per call."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.program = cls.srv.fresh_program(analyze=True, fixture=FIXTURE32)

    def sites(self, *args, program=None):
        out = self.ok("stack", "call-sites", "--file", program or self.program, "--json", *args).out
        return json.loads(out)["sites"]

    def test_lists_every_call_with_the_arguments_the_decompiler_passes(self):
        sites = self.sites("--function", "caller")
        self.assertEqual([(s["kind"], s.get("targetName"), s["argCount"]) for s in sites],
                         [("call", "one", 1), ("call", "add3", 3), ("call", "add3", 3),
                          ("call", "std2", 2), ("indirect", None, 2)])
        # No ADD ESP follows the call to one(); its argument is still found.
        self.assertEqual([a["text"] for a in sites[0]["args"]], ["param_1"])
        self.assertEqual([a["text"] for a in sites[1]["args"]][2], "0x7")
        self.assertTrue(all(a["size"] == 4 for s in sites for a in s["args"]))
        self.assertTrue(all(s["spBefore"] < 0 for s in sites), sites)

    def test_extrapop_names_its_source(self):
        one, add3, _, std2, indirect = self.sites("--function", "caller")
        # cdecl: only the return address; stdcall: 8 argument bytes on top.
        self.assertEqual((one["extrapop"], add3["extrapop"]), (4, 4))
        self.assertEqual((std2["calleePurge"], std2["extrapop"], std2["extrapopSource"]), (8, 12, "callee-purge"))
        self.assertEqual(indirect["extrapopSource"], "default-convention")
        self.assertNotIn("target", indirect)
        self.assertNotIn("override", one)

    def test_an_override_is_reported_where_the_decompiler_uses_it(self):
        program = self.srv.fresh_program(analyze=True, fixture=FIXTURE32)
        before = self.sites("--function", "caller", program=program)
        first_add3, second_add3, one, indirect = before[1], before[2], before[0], before[4]
        self.ok("stack", "set-depth-change", "--file", program, "--address", "0x" + first_add3["address"],
                "--stack-depth-change", "16")
        # Equal to the default convention's extrapop: Ghidra does not treat it as an override.
        self.ok("stack", "set-depth-change", "--file", program, "--address", "0x" + one["address"],
                "--stack-depth-change", "4")
        after = self.sites("--function", "caller", program=program)
        self.assertEqual((after[1]["override"], after[1]["overrideUsed"], after[1]["extrapop"],
                          after[1]["extrapopSource"]), (16, True, 16, "override"))
        # Ghidra matches overrides by callee, so the other call to add3 gets it too.
        self.assertNotIn("override", after[2])
        self.assertEqual(after[2]["extrapop"], 16)
        self.assertIn("another call to add3", after[2]["extrapopSource"])
        self.assertEqual((after[0]["override"], after[0]["overrideUsed"], after[0]["extrapopSource"]),
                         (4, False, "callee-purge"))
        text = self.ok("stack", "call-sites", "--file", program, "--function", "caller").out.splitlines()
        self.assertIn("override=4 (ignored)", text[0])
        self.assertIn("extrapop=16 (override)  override=16  ", text[1])
        self.assertEqual(second_add3["extrapop"], 4)
        self.assertEqual(indirect["address"], after[4]["address"])

    def test_one_site_and_its_text_row(self):
        std2 = self.sites("--function", "caller")[3]
        only = self.sites("--site", "0x" + std2["address"])
        self.assertEqual(only, [std2])
        row = self.ok("stack", "call-sites", "--file", self.program, "--site", "0x" + std2["address"]).out.strip()
        self.assertRegex(row, r"^%s  call  std2 @ \w+  extrapop=12 \(callee-purge\)  sp=-?\d+\.\.-?\d+  "
                              r"args=2 \[\w+:4, \w+:4\]$" % std2["address"])

    def test_a_jump_to_another_function_is_a_tail_call(self):
        sites = self.sites("--function", "tail")
        self.assertEqual([(s["kind"], s["targetName"]) for s in sites], [("tail", "one")])

    def test_misses_are_errors(self):
        add3 = self.sites("--function", "caller")[1]
        after_call = "0x%x" % (int(add3["address"], 16) + 5)
        r = self.fails("stack", "call-sites", "--file", self.program, "--site", after_call, mentions="No call at")
        self.assertEqual(r.out, "")
        self.fails("stack", "call-sites", "--file", self.program, "--function", "tail",
                   "--site", "0x" + add3["address"], mentions="is not inside tail")
        self.fails("stack", "call-sites", "--file", self.program, "--function", "no_such_function",
                   mentions="No function matched")
        self.fails("stack", "call-sites", "--file", self.program, mentions="--function")
        self.assertEqual(self.sites("--function", "one"), [])

    def test_needs_no_password(self):
        self.ok("stack", "call-sites", "--file", self.program, "--function", "caller", password=None)


class ExplicitThis(E2ETest):
    """`function update --parameter this=X *` on __thiscall: Ghidra drops the entry; say so."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True)
        self.f = ("--file", self.program)
        self.at = ("--address", hx(SYM["helper"]))
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "Base",
                "--definition", "struct Base { int v; };")

    def update(self, this_type, *params):
        return self.ok("function", "update", *self.f, *self.at, "--calling-convention", "__thiscall",
                       "--parameter", "this=" + this_type, *[x for p in params for x in ("--parameter", p)])

    def test_a_dropped_this_is_reported_with_the_way_out(self):
        r = self.update("Base *", "a=int")
        self.assertIn("`this` was NOT retyped: requested 'Base *', stored 'void *'", r.err)
        self.assertIn("is not in a class", r.err)
        self.assertIn("namespace create-class --parent / --name Base", r.err)
        self.assertIn("function set-class-association --address %08x --class /Base" % SYM["helper"], r.err)
        # The rest of the request landed, and is not reported as shifted by one.
        self.assertNotIn("disagrees", r.err)
        self.assertRegex(r.out, r"\[0\] this : void \*")
        self.assertRegex(r.out, r"\[1\] a : int")

    def test_following_the_advice_types_this_and_silences_the_warning(self):
        self.ok("namespace", "create-class", *self.f, "--parent", "/", "--name", "Base")
        r = self.update("Base *", "a=int")
        self.assertIn("NOT retyped", r.err)
        self.assertNotIn("create-class", r.err)
        self.ok("function", "set-class-association", *self.f, *self.at, "--class", "/Base")
        r = self.update("Base *", "a=int")
        self.assertNotIn("WARN", r.err)
        self.assertRegex(r.out, r"\[0\] this : Base \*")

    def test_a_this_that_disagrees_with_the_class_is_reported(self):
        self.ok("namespace", "create-class", *self.f, "--parent", "/", "--name", "Base")
        self.ok("function", "set-class-association", *self.f, *self.at, "--class", "/Base")
        r = self.update("int *", "a=int")
        self.assertIn("requested 'int *', stored 'Base *'", r.err)
        self.assertIn("is in class /Base", r.err)
        self.assertNotIn("set-class-association --address", r.err)

    def test_other_mismatches_are_still_reported_in_the_right_position(self):
        # Without an explicit `this`, the request is one shorter than the stored list.
        r = self.ok("function", "update", *self.f, *self.at, "--calling-convention", "__thiscall",
                    "--parameter", "a=int")
        self.assertNotIn("WARN", r.err)


class MachineReadable(E2ETest):
    """`--json` on `function show` / `function disassemble`: nothing to parse by column."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.program = cls.srv.fresh_program(analyze=True, fixture=FIXTURE32)
        cls.f = ("--file", cls.program)

    def entry(self, name):
        return "0x" + self.ok("function", "find", *self.f, "--query", name, "--name").out.split()[0]

    def test_show_has_every_field_whether_set_or_not(self):
        shown = json.loads(self.ok("function", "show", *self.f, "--address", self.entry("_start"), "--json").out)
        for key in ("name", "entryPoint", "namespace", "signature", "callingConvention", "returnType",
                    "stackPurge", "stackPurgeKnown", "stackFrameSize", "hasVarArgs", "noReturn", "thunk"):
            self.assertIn(key, shown)
        self.assertEqual((shown["name"], shown["namespace"], shown["parameters"]), ("_start", "/", []))

    def test_show_parameters(self):
        entry = self.entry("add3")
        self.ok("function", "update", *self.f, "--address", entry, "--calling-convention", "__thiscall",
                "--return-type", "int", "--parameter", "a=int", "--parameter", "b=char *")
        shown = json.loads(self.ok("function", "show", *self.f, "--address", entry, "--json").out)
        self.assertEqual([(p["ordinal"], p["name"], p["dataType"], p["dataTypePath"], p["auto"])
                          for p in shown["parameters"]],
                         [(0, "this", "void *", "/void *", True), (1, "a", "int", "/int", False),
                          (2, "b", "char *", "/char *", False)])
        self.assertEqual((shown["callingConvention"], shown["returnType"]), ("__thiscall", "int"))
        self.assertIn("add3(", shown["signature"])
        self.assertTrue(all(p["storage"] for p in shown["parameters"]))

    def test_disassemble_separates_mnemonic_and_operands(self):
        reply = json.loads(self.ok("function", "disassemble", *self.f, "--function", "caller", "--json").out)
        ins = reply["instructions"]
        self.assertEqual((reply["function"], reply["count"]), ("caller", len(ins)))
        self.assertEqual((ins[0]["mnemonic"], ins[0]["operands"], ins[0]["bytes"], ins[0]["label"]),
                         ("PUSH", ["ESI"], "56", "caller"))
        self.assertNotIn("label", ins[1])
        # A stack operand: plain in `operands`, with the listing's markup in `representation`.
        load = ins[2]
        self.assertEqual((load["mnemonic"], load["operands"]), ("MOV", ["ESI", "dword ptr [ESP + 0xc]"]))
        self.assertIn("Stack[", load["representation"])
        self.assertEqual(ins[-1]["mnemonic"], "RET")
        self.assertEqual(ins[-1]["operands"], [])
        calls = [i["operands"][0] for i in ins if i["mnemonic"] == "CALL"]
        self.assertEqual(len(calls), 5)

    def test_text_output_is_unchanged(self):
        first = self.ok("function", "disassemble", *self.f, "--function", "caller").out.splitlines()[0]
        self.assertRegex(first, r"^[0-9a-f]{8}  56 +PUSH ESI$")


class StackPurge(E2ETest):
    """`function update --stack-purge`, and the warning when the purge contradicts the code."""

    def setUp(self):
        self.program = self.srv.fresh_program(analyze=True, fixture=FIXTURE32)
        self.f = ("--file", self.program)

    def at(self, name):
        return ("--address", "0x" + self.ok("function", "find", *self.f, "--query", name, "--name").out.split()[0])

    def shown(self, name):
        return json.loads(self.ok("function", "show", *self.f, *self.at(name), "--json").out)

    def test_update_sets_the_purge_and_prints_it(self):
        r = self.ok("function", "update", *self.f, *self.at("std2"), "--calling-convention", "__stdcall",
                    "--parameter", "a=int", "--parameter", "b=int", "--stack-purge", "8")
        self.assertIn("stack purge:        8", r.out)
        self.assertNotIn("WARN", r.err)
        self.assertEqual((self.shown("std2")["stackPurgeKnown"], self.shown("std2")["stackPurge"]), (True, 8))

    def test_an_unknown_purge_is_reported_with_the_ret_of_the_function(self):
        at = self.at("std2")  # ends in RET 0x8
        self.ok("function", "set-purge", *self.f, *at, "--purge", str(0x7fffffff))
        self.assertFalse(self.shown("std2")["stackPurgeKnown"])
        self.assertIn("stack purge:        unknown", self.ok("function", "show", *self.f, *at).out)
        r = self.ok("function", "update", *self.f, *at, "--calling-convention", "__stdcall")
        self.assertIn("stack purge of std2 is unknown", r.err)
        self.assertIn("RET 0x8", r.err)
        self.assertIn("--stack-purge 8", r.err)
        self.assertIn("stack purge:        unknown", r.out)

    def test_cdecl_on_a_function_that_pops_its_arguments_is_questioned(self):
        r = self.ok("function", "update", *self.f, *self.at("std2"), "--calling-convention", "__cdecl")
        self.assertIn("__cdecl means the caller removes the arguments", r.err)
        self.assertIn("RET 0x8", r.err)

    def test_a_purge_that_contradicts_the_code_is_reported(self):
        r = self.ok("function", "update", *self.f, *self.at("add3"), "--stack-purge", "12")
        self.assertIn("stored stack purge is 12, but the function returns with a plain RET", r.err)
        r = self.ok("function", "update", *self.f, *self.at("add3"), "--stack-purge", "0")
        self.assertNotIn("WARN", r.err)
        self.fails("function", "update", *self.f, *self.at("add3"), "--stack-purge=-4")

    def test_a_consistent_function_gets_no_purge_warning(self):
        r = self.ok("function", "update", *self.f, *self.at("add3"), "--calling-convention", "__cdecl")
        self.assertNotIn("WARN", r.err)
