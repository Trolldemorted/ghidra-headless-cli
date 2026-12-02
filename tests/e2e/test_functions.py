"""Function-level procedures."""

import json

from harness import E2ETest, SYM, hx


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
