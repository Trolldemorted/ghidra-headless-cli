"""Data-type management."""

import json

from harness import E2ETest


class DataTypes(E2ETest):

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)

    def struct(self, name, fields, *extra):
        return self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", name,
                       "--fields", json.dumps(fields), *extra)

    def show(self, path):
        return self.ok("datatype", "show", *self.f, "--path", path).out

    def detail(self, path):
        out = self.ok("datatype", "show", *self.f, "--path", path, "--json").out
        data = json.loads(out)
        return data.get("detail", data)

    # ---- create / show / delete ------------------------------------------

    def test_create_show_delete(self):
        self.struct("S", [{"name": "a", "type": "int"}, {"name": "b", "type": "char"}])
        text = self.show("/S")
        self.assertIn("int a;", text)
        self.assertIn("char b;", text)
        self.ok("datatype", "delete", *self.f, "--path", "/S")
        self.fails("datatype", "show", *self.f, "--path", "/S")

    def test_64_bit_enum_values_survive(self):
        # 2^53 + 1 is the first integer an f64 cannot hold.
        self.ok("datatype", "create", *self.f, "--kind", "enum", "--name", "E", "--enum-size", "8",
                "--entries", json.dumps([{"name": "BIG", "value": 9007199254740993},
                                         {"name": "NEG", "value": -2}]))
        text = self.show("/E")
        self.assertIn("BIG=9007199254740993", text)
        self.assertIn("NEG=-2", text)

    def test_body_flags_must_be_json_arrays(self):
        r = self.fails("datatype", "create", *self.f, "--kind", "struct", "--name", "X",
                       "--fields", '{"name":"a","type":"int"}', mentions="must be a JSON array")
        self.fails("datatype", "show", *self.f, "--path", "/X")
        self.assertNotIn("created", r.text)

    def test_body_flags_must_match_the_kind(self):
        self.fails("datatype", "create", *self.f, "--kind", "enum", "--name", "X",
                   "--fields", '[{"name":"a","type":"int"}]', mentions="does not apply")
        self.fails("datatype", "create", *self.f, "--kind", "struct", "--name", "X",
                   "--entries", '[{"name":"A","value":1}]', mentions="does not apply")
        self.fails("datatype", "show", *self.f, "--path", "/X")

    # ---- protection of built-ins -----------------------------------------

    def test_builtins_cannot_be_replaced_or_deleted(self):
        self.fails("datatype", "replace", *self.f, "--kind", "struct", "--name", "int",
                   "--fields", '[{"name":"a","type":"char"}]', mentions="built-in")
        # Built-ins appear in the program once something uses them; deleting
        # one would turn those fields into -BAD-.
        self.struct("P", [{"name": "p", "type": "int *"}, {"name": "i", "type": "int"}])
        self.fails("datatype", "delete", *self.f, "--path", "/int", mentions="built-in")
        self.fails("datatype", "delete", *self.f, "--path", "/int *", mentions="built-in")
        self.assertIn("int *p;", self.show("/P"))

    # ---- limits -----------------------------------------------------------

    def test_struct_size_is_capped(self):
        reply = self.rpc({"procedure": "CreateDataType", "file": self.program, "kind": "struct",
                          "name": "Huge", "size": 2000000000, "enumSize": 4, "varArgs": False,
                          "noReturn": False, "fields": []})
        self.assertFalse(reply["success"])

    def test_deeply_nested_parentheses_are_rejected_quickly(self):
        # Ghidra's C parser backtracks exponentially on these (a minute at 24).
        nested = "(" * 30 + "x" + ")" * 30
        self.fails("datatype", "create", *self.f, "--name", "Deep",
                   "--definition", "struct Deep { int a[sizeof(%s)]; };" % nested,
                   mentions="parentheses", timeout=30)

    # ---- edit by definition -----------------------------------------------

    def test_edit_by_definition_edits_the_type_in_its_category(self):
        # The parser creates types in the root category; the edit used to
        # leave /Cat/T alone and create a second T in the root.
        self.ok("datatype", "replace", *self.f, "--path", "/Cat/T", "--kind", "struct",
                "--fields", '[{"name":"old","type":"int"}]')
        self.ok("datatype", "edit", *self.f, "--path", "/Cat/T",
                "--definition", "struct T { char renewed; };")
        self.assertIn("char renewed;", self.show("/Cat/T"))
        self.fails("datatype", "show", *self.f, "--path", "/T")

    # ---- fields -----------------------------------------------------------

    def filler(self):
        """A 16-byte struct that is all undefined filler."""
        reply = self.rpc({"procedure": "CreateDataType", "file": self.program, "kind": "struct",
                          "name": "Fill", "size": 16, "enumSize": 4, "varArgs": False,
                          "noReturn": False, "fields": []})
        self.assertTrue(reply["success"], reply)

    def test_undefined_filler_cannot_be_named_or_commented(self):
        self.filler()
        self.fails("datatype", "set-field-name", *self.f, "--path", "/Fill", "--field", "@0x4",
                   "--name", "foo", mentions="undefined filler")
        self.fails("datatype", "set-field-comment", *self.f, "--path", "/Fill", "--field", "@0x4",
                   "--comment", "hi", mentions="undefined filler")
        self.assertNotIn("foo", self.show("/Fill"))

    def test_filler_becomes_a_field_by_typing_it(self):
        self.filler()
        self.ok("datatype", "set-field-type", *self.f, "--path", "/Fill", "--field", "@0x4", "--type", "char")
        # A longer type needs --force.
        self.fails("datatype", "set-field-type", *self.f, "--path", "/Fill", "--field", "@0x8", "--type", "int",
                   mentions="does not match")
        self.ok("datatype", "set-field-type", *self.f, "--path", "/Fill", "--field", "@0x8", "--type", "int",
                "--force")
        r = self.ok("datatype", "set-field-name", *self.f, "--path", "/Fill", "--field", "@0x8",
                    "--name", "my field")
        # Ghidra rewrites the space; the reply shows what was stored.
        self.assertIn("my_field", r.text)
        self.ok("datatype", "set-field-comment", *self.f, "--path", "/Fill", "--field", "@0x8",
                "--comment", "has a } brace")
        text = self.show("/Fill")
        self.assertIn("int my_field;", text)
        self.assertEqual(self.detail("/Fill")["size"], 16)
        # The brace in the comment must not cut the C output short.
        self.assertTrue(text.rstrip().endswith("};"), text)

    def test_retyping_a_bitfield_needs_force(self):
        self.ok("datatype", "create", *self.f, "--name", "BF",
                "--definition", "struct BF { unsigned a:3; unsigned b:5; int z; };")
        self.fails("datatype", "set-field-type", *self.f, "--path", "/BF", "--field", "a", "--type", "uchar",
                   mentions="bitfield")
        names = [fld["name"] for fld in self.detail("/BF")["fields"]]
        self.assertEqual(names, ["a", "b", "z"])

    # ---- referrers --------------------------------------------------------

    def test_referrers_are_told_apart_by_full_path(self):
        # /A/X/T and /B/X/T used to be the same "X/T" to the referrer search.
        for path, field in (("/A/X/T", "int"), ("/B/X/T", "char")):
            self.ok("datatype", "replace", *self.f, "--path", path, "--kind", "struct",
                    "--fields", json.dumps([{"name": "v", "type": field}]))
        self.struct("UsesA", [{"name": "t", "type": "/A/X/T"}])
        r = self.ok("datatype", "delete", *self.f, "--path", "/B/X/T")
        self.assertNotIn("UsesA", r.text)
        r = self.ok("datatype", "delete", *self.f, "--path", "/A/X/T")
        self.assertIn("/UsesA", r.text)

    def test_list_shows_types_in_nested_categories(self):
        self.ok("datatype", "replace", *self.f, "--path", "/Top/Mid/Leaf/T", "--kind", "struct",
                "--fields", '[{"name":"v","type":"int"}]')
        for category in ("/Top", "/Top/", "Top"):
            out = self.ok("datatype", "list", *self.f, "--category", category).out
            self.assertIn("Mid/", out, category)
            self.assertIn("Leaf/", out, category)
            self.assertIn("T ", out, category)


class RenameFunctionDefinition(E2ETest):

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)
        self.ok("datatype", "replace", *self.f, "--kind", "funcdef", "--path", "/functions/noop_old_t",
                "--return-type", "void",
                "--parameters", '[{"name":"a","type":"byte"}]')
        self.ok("datatype", "create", *self.f, "--name", "vt",
                "--fields", '[{"name":"slot","type":"noop_old_t *"}]', "--kind", "struct")

    def paths(self):
        return {t["path"] for t in json.loads(self.ok("datatype", "list", *self.f, "--json").out)
                if "noop" in t["path"]}

    def field_type(self):
        detail = json.loads(self.ok("datatype", "show", *self.f, "--path", "/vt", "--json").out)["detail"]
        return detail["fields"][0]["type"]

    def test_rename_is_in_place(self):
        done = self.ok("datatype", "edit", *self.f, "--path", "/functions/noop_old_t", "--rename", "noop_new_t")
        self.assertNotIn("still named", done.text)
        self.fails("datatype", "show", *self.f, "--name", "noop_old_t")
        self.fails("datatype", "show", *self.f, "--path", "/functions/noop_old_t")
        self.assertEqual(self.paths(), {"/functions/noop_new_t", "/functions/noop_new_t *"})
        self.assertEqual(self.field_type(), "noop_new_t *")
        # A later edit of the renamed type is what the struct field sees.
        self.ok("datatype", "edit", *self.f, "--path", "/functions/noop_new_t",
                "--parameters", '[{"name":"a","type":"int"}]')
        self.assertIn("(*slot)(int)", self.ok("datatype", "show", *self.f, "--path", "/vt").out)
        self.assertEqual(self.paths(), {"/functions/noop_new_t", "/functions/noop_new_t *"})

    def test_a_namesake_in_another_category_is_reported_not_hidden(self):
        # Same name, other category: a different type, untouched by the rename.
        self.ok("datatype", "create", *self.f, "--kind", "funcdef", "--name", "noop_old_t", "--return-type", "void")
        self.fails("datatype", "show", *self.f, "--name", "noop_old_t", mentions="ambiguous")
        self.ok("datatype", "show", *self.f, "--name", "noop_old_t", "--category", "/functions")
        done = self.ok("datatype", "edit", *self.f, "--path", "/functions/noop_old_t", "--rename", "noop_new_t")
        self.assertIn("still named 'noop_old_t': /noop_old_t", done.text)
        self.assertEqual(self.field_type(), "noop_new_t *")
        self.ok("datatype", "show", *self.f, "--name", "noop_old_t")


class TypeByPath(E2ETest):
    """`--type` takes a name or a full path; a path is honoured exactly."""

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)
        # The same leaf name twice: a funcdef in /functions, and a root
        # typedef that is a pointer to it.
        self.ok("datatype", "replace", *self.f, "--kind", "funcdef", "--path", "/functions/dtor_t",
                "--return-type", "void")
        self.ok("datatype", "create", *self.f, "--kind", "typedef", "--name", "dtor_t",
                "--base", "/functions/dtor_t *")
        self.ok("datatype", "replace", *self.f, "--kind", "struct", "--path", "/Cat/Elem",
                "--fields", '[{"name":"v","type":"short"}]')
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "S",
                "--fields", '[{"name":"vtable","type":"longlong[2]"}]')

    def retype(self, type_, **kw):
        check = self.fails if "mentions" in kw or kw.pop("fails", False) else self.ok
        return check("datatype", "set-field-type", *self.f, "--path", "/S", "--field", "vtable",
                     "--type", type_, "--force", **kw)

    def vtable(self):
        detail = json.loads(self.ok("datatype", "show", *self.f, "--path", "/S", "--json").out)["detail"]
        return detail["fields"][0]["type"], detail["fields"][0]["size"]

    def test_root_path_wins_over_a_namesake_in_a_category(self):
        self.retype("/dtor_t")
        self.assertEqual(self.vtable(), ("dtor_t", 8))

    def test_path_with_pointer_and_array_decorations(self):
        # Largest first: a field can shrink, and grow back into the freed bytes.
        self.retype("/Cat/Elem *[2]")
        self.assertEqual(self.vtable(), ("Elem *[2]", 16))
        self.retype("/dtor_t[2]")
        self.assertEqual(self.vtable(), ("dtor_t[2]", 16))
        self.retype("/functions/dtor_t *")
        self.assertEqual(self.vtable(), ("dtor_t *", 8))
        self.retype("/Cat/Elem[3]")
        self.assertEqual(self.vtable(), ("Elem[3]", 6))

    def test_bare_ambiguous_name_names_the_way_out(self):
        self.retype("dtor_t", mentions='"/dtor_t *"')
        self.retype("dtor_t *", mentions="ambiguous")

    def test_a_path_is_not_a_name_search(self):
        # Elem exists only in /Cat: "/Elem" is a miss, not "close enough".
        self.retype("/Elem", mentions="/Cat/Elem")
        self.retype("/Nope", fails=True)
        self.retype("/Cat/Nope *", fails=True)
        # Built-ins are in the root.
        self.retype("/int")
        self.assertEqual(self.vtable(), ("int", 4))
        self.retype("/char *")
        self.assertEqual(self.vtable(), ("char *", 8))


class AnonymousNestedTypes(E2ETest):
    """The parser numbers anonymous nested types from 1 on every parse."""

    FIRST = "struct A { union { long long big; char raw[64]; } u; };"
    SECOND = "struct B { union { int x; struct { short lo; short hi; }; } pos; };"

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)
        made = self.ok("datatype", "create", *self.f, "--name", "A", "--definition", self.FIRST)
        (self.union,) = self.named(made)

    def named(self, result):
        """The generated type paths a command reported."""
        line = [l for l in result.err.splitlines() if "anonymous nested types are named" in l]
        return line[0].split("named: ")[1].split(", ") if line else []

    def size(self, path):
        return json.loads(self.ok("datatype", "show", *self.f, "--path", path, "--json").out)["size"]

    def check_first_is_intact(self):
        self.assertEqual(self.size(self.union), 64)
        self.assertEqual(self.size("/A"), 64)

    def test_create_does_not_reuse_a_taken_name(self):
        # Parsed on its own, SECOND's union gets the very name FIRST's has.
        made = self.ok("datatype", "create", *self.f, "--name", "B", "--definition", self.SECOND)
        self.check_first_is_intact()
        self.assertEqual(self.size("/B"), 4)
        names = self.named(made)
        self.assertEqual(len(names), 2)
        self.assertNotIn(self.union, names)
        self.assertFalse([n for n in names if "conflict" in n], names)

    def test_edit_and_replace_do_not_overwrite(self):
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "B",
                "--fields", '[{"name":"x","type":"int"}]')
        edited = self.named(self.ok("datatype", "edit", *self.f, "--path", "/B", "--definition", self.SECOND))
        self.check_first_is_intact()
        self.assertEqual(len(edited), 2)
        self.assertNotIn(self.union, edited)
        replaced = self.named(self.ok("datatype", "replace", *self.f, "--path", "/C", "--definition",
                                      self.SECOND.replace("struct B", "struct C")))
        self.check_first_is_intact()
        # Same anonymous definitions as B's: the existing ones are reused.
        self.assertEqual(replaced, edited)

    def test_repeating_the_same_edit_adds_nothing(self):
        before = self.ok("datatype", "list", *self.f, "--json").out
        again = self.ok("datatype", "edit", *self.f, "--path", "/A", "--definition", self.FIRST)
        self.assertEqual(self.named(again), [self.union])
        self.assertEqual(self.ok("datatype", "list", *self.f, "--json").out, before)

    def test_a_named_nested_definition_may_not_overwrite(self):
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "Inner",
                "--fields", '[{"name":"keep","type":"longlong"}]')
        snippet = "struct A { struct Inner { char other; } in; };"
        self.fails("datatype", "edit", *self.f, "--path", "/A", "--definition", snippet, mentions="Inner")
        self.assertEqual(self.size("/Inner"), 8)
        self.check_first_is_intact()
        # Referring to it without a body is fine.
        self.ok("datatype", "edit", *self.f, "--path", "/A", "--definition", "struct A { struct Inner in; };")
        self.assertEqual(self.size("/A"), 8)


class FieldPayloadKeys(E2ETest):
    """JSON field payloads: `count` makes an array, and no key is read and dropped."""

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "Probe",
                "--definition", "struct Probe { byte pad[8]; uint v; };")

    def detail(self, path="/Probe"):
        return json.loads(self.ok("datatype", "show", *self.f, "--path", path, "--json").out)

    def fields(self, path="/Probe"):
        return [(f["name"], f["type"], f["offset"]) for f in self.detail(path)["detail"]["fields"]]

    def test_count_makes_an_array_field(self):
        r = self.ok("datatype", "edit", *self.f, "--path", "/Probe", "--replace-fields", "--add-fields",
                    json.dumps([{"name": "arr", "type": "byte", "count": 16}, {"name": "x", "type": "uint"}]))
        self.assertIn("size 0x14", r.text)
        self.assertEqual(self.fields(), [("arr", "byte[16]", 0), ("x", "uint", 16)])

    def test_count_works_on_create_and_replace_too(self):
        payload = json.dumps([{"name": "a", "type": "uint", "count": 3}])
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "C1", "--fields", payload)
        self.ok("datatype", "replace", *self.f, "--path", "/Probe", "--kind", "union", "--fields", payload)
        self.assertEqual(self.fields("/C1"), [("a", "uint[3]", 0)])
        self.assertEqual(self.fields(), [("a", "uint[3]", 0)])

    def test_a_bad_count_is_refused_and_nothing_changes(self):
        before = self.fields()
        for field, text in (({"type": "byte", "count": 0}, "at least 1"),
                            ({"type": "byte", "count": "many"}, "count"),
                            ({"type": "byte[4]", "count": 4}, "both an array type")):
            self.fails("datatype", "edit", *self.f, "--path", "/Probe", "--replace-fields",
                       "--add-fields", json.dumps([dict(field, name="arr")]), mentions=text)
        self.assertEqual(self.fields(), before)

    def test_unknown_keys_are_refused_and_nothing_changes(self):
        before = self.fields()
        self.fails("datatype", "edit", *self.f, "--path", "/Probe", "--replace-fields", "--add-fields",
                   json.dumps([{"name": "arr", "type": "byte", "length": 16}]), mentions="Unknown field key 'length'")
        # Keys that `datatype show --json` prints but that cannot be set.
        self.fails("datatype", "edit", *self.f, "--path", "/Probe", "--add-fields",
                   json.dumps([{"name": "late", "type": "byte", "offset": 64}]), mentions="'offset' cannot be set")
        self.fails("datatype", "create", *self.f, "--kind", "struct", "--name", "C2", "--fields",
                   json.dumps([{"name": "a", "type": "int", "bits": 3}]), mentions="Unknown field key 'bits'")
        self.fails("datatype", "create", *self.f, "--kind", "enum", "--name", "E2", "--enum-size", "4",
                   "--entries", json.dumps([{"name": "A", "value": 1, "val": 2}]), mentions="Unknown enum entry key")
        self.fails("datatype", "create", *self.f, "--kind", "funcdef", "--name", "F2", "--return-type", "int",
                   "--parameters", json.dumps([{"name": "a", "type": "int", "count": 2}]),
                   mentions="Unknown parameter key")
        self.assertEqual(self.fields(), before)
        self.fails("datatype", "show", *self.f, "--path", "/C2")

    def test_comments_are_stored(self):
        self.ok("datatype", "edit", *self.f, "--path", "/Probe", "--add-fields",
                json.dumps([{"name": "tail", "type": "byte", "comment": "last one"}]))
        tail = self.detail()["detail"]["fields"][-1]
        self.assertEqual((tail["name"], tail["comment"]), ("tail", "last one"))
        self.ok("datatype", "create", *self.f, "--kind", "enum", "--name", "E3", "--enum-size", "4",
                "--entries", json.dumps([{"name": "A", "value": 1, "comment": "first"}]))
        self.assertEqual(self.detail("/E3")["detail"]["entries"][0]["comment"], "first")


class FieldByOffset(E2ETest):
    """`--field @0xN` addresses the field that STARTS at N, never the one that contains it."""

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program, "--path", "/W")
        self.ok("datatype", "create", "--file", self.program, "--kind", "struct", "--name", "Inner",
                "--definition", "struct Inner { int s0; int s1; };")
        self.ok("datatype", "create", "--file", self.program, "--kind", "struct", "--name", "W",
                "--definition", "struct W { char pad[16]; Inner base; int a; };")

    def fields(self):
        out = self.ok("datatype", "show", *self.f, "--json").out
        return [(f["name"], f["type"], f["offset"]) for f in json.loads(out)["detail"]["fields"]]

    def test_an_offset_inside_a_field_is_refused_by_every_verb(self):
        before = self.fields()
        r = self.fails("datatype", "set-field-name", *self.f, "--field", "@0x4", "--name", "TRAP",
                       mentions="No field starts at offset 0x4")
        self.assertIn("inside field 'pad'", r.text)
        self.assertIn("16 bytes", r.text)
        self.assertIn("Use @0x0", r.text)
        r = self.fails("datatype", "set-field-name", *self.f, "--field", "@0x14", "--name", "TRAP",
                       mentions="inside field 'base'")
        self.assertIn("/Inner", r.text)
        self.assertIn("embeds that type by value", r.text)
        self.fails("datatype", "set-field-comment", *self.f, "--field", "@0x4", "--comment", "x",
                   mentions="No field starts at")
        self.fails("datatype", "set-field-type", *self.f, "--field", "@0x4", "--type", "char",
                   mentions="No field starts at")
        self.assertEqual(self.fields(), before)

    def test_the_start_offset_still_works(self):
        self.ok("datatype", "set-field-name", *self.f, "--field", "@0x10", "--name", "renamed")
        self.ok("datatype", "set-field-name", *self.f, "--field", "@0x18", "--name", "last")
        self.assertEqual(self.fields(), [("pad", "char[16]", 0), ("renamed", "Inner", 16), ("last", "int", 24)])
        self.fails("datatype", "set-field-name", *self.f, "--field", "@0x99", "--name", "x",
                   mentions="No component at offset")


class FlattenedNestedType(E2ETest):
    """An edit that dissolves a struct embedded by value says so; size and offsets do not show it."""

    FLAT = [{"name": "s0", "type": "int"}, {"name": "s1", "type": "int"}, {"name": "own", "type": "int"}]

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "Base",
                "--definition", "struct Base { int s0; int s1; };")
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "Derived",
                "--definition", "struct Derived { Base base; int own; };")

    def assert_warned(self, r):
        self.assertIn("no longer embeds 1 nested type(s)", r.err)
        self.assertIn("field 'base' of type /Base (offset 0x0, 8 bytes), now 2 separate field(s)", r.err)
        self.assertIn("It had 2 field(s) and now has 3", r.err)
        self.assertIn("datatype show --json", r.err)
        self.assertIn("size 0xc", r.text)  # same size as before: nothing else gives it away

    def test_edit_replace_fields(self):
        self.assert_warned(self.ok("datatype", "edit", *self.f, "--path", "/Derived", "--replace-fields",
                                   "--add-fields", json.dumps(self.FLAT)))

    def test_edit_by_definition(self):
        self.assert_warned(self.ok("datatype", "edit", *self.f, "--path", "/Derived",
                                   "--definition", "struct Derived { int s0; int s1; int own; };"))

    def test_replace(self):
        self.assert_warned(self.ok("datatype", "replace", *self.f, "--path", "/Derived", "--kind", "struct",
                                   "--fields", json.dumps(self.FLAT)))
        self.assert_warned(self.ok("datatype", "replace", *self.f, "--kind", "struct", "--name", "Derived",
                                   "--definition", "struct Derived { Base base; int own; };") and
                           self.ok("datatype", "replace", *self.f, "--kind", "struct", "--name", "Derived",
                                   "--definition", "struct Derived { int s0; int s1; int own; };"))

    def test_keeping_the_nested_type_is_quiet(self):
        for args in (("--replace-fields", "--add-fields",
                      json.dumps([{"name": "renamed", "type": "Base"}, {"name": "own", "type": "int"},
                                  {"name": "more", "type": "int"}])),
                     ("--definition", "struct Derived { int first; Base moved[2]; };"),
                     ("--add-fields", json.dumps([{"name": "tail", "type": "char"}]))):
            r = self.ok("datatype", "edit", *self.f, "--path", "/Derived", *args)
            self.assertNotIn("no longer embeds", r.err)

    def test_a_pointer_to_a_struct_is_not_an_embedding(self):
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "Ptr",
                "--definition", "struct Ptr { Base *p; int own; };")
        r = self.ok("datatype", "edit", *self.f, "--path", "/Ptr", "--replace-fields",
                    "--add-fields", json.dumps([{"name": "p", "type": "void *"}]))
        self.assertNotIn("no longer embeds", r.err)


class DefinitionKeepsWhatCCannotSay(E2ETest):
    """Re-parsing a type through --definition keeps named function types, description and comments."""

    VT = ("struct VT { void (*getSize)(struct CDrawable *, int *); int (*twin)(int); int x; };")

    def setUp(self):
        self.program = self.srv.fresh_program()
        self.f = ("--file", self.program)
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "CDrawable",
                "--definition", "struct CDrawable { int v; };")
        self.funcdef("CDrawable_GetSize", "void", [("self", "CDrawable *"), ("out", "int *")], "__thiscall")
        self.funcdef("Twin_A", "int", [("a", "int")])
        self.funcdef("Twin_B", "int", [("b", "int")])
        self.ok("datatype", "create", *self.f, "--kind", "struct", "--name", "VT", "--fields", json.dumps([
            {"name": "getSize", "type": "CDrawable_GetSize *", "comment": "slot 0"},
            {"name": "twin", "type": "Twin_B *", "comment": "slot 1"},
            {"name": "x", "type": "int", "comment": "the x"}]))
        self.ok("datatype", "edit", *self.f, "--path", "/VT", "--description", "provenance of VT")

    def funcdef(self, name, ret, params, convention=None):
        extra = ("--calling-convention", convention) if convention else ()
        self.ok("datatype", "create", *self.f, "--kind", "funcdef", "--name", name, "--return-type", ret,
                "--parameters", json.dumps([{"name": n, "type": t} for n, t in params]), *extra)

    def detail(self, path="/VT"):
        return json.loads(self.ok("datatype", "show", *self.f, "--path", path, "--json").out)["detail"]

    def fields(self):
        return [(f["name"], f["type"], f.get("comment")) for f in self.detail()["fields"]]

    def generated(self):
        return [line for line in self.ok("datatype", "list", *self.f).out.splitlines() if "_func_" in line]

    def test_the_same_definition_again_changes_nothing(self):
        before = self.fields()
        r = self.ok("datatype", "edit", *self.f, "--path", "/VT", "--definition", self.VT)
        self.assertEqual(self.fields(), before)
        self.assertEqual(self.detail()["description"], "provenance of VT")
        self.assertEqual(self.generated(), [])
        self.assertIn("getSize: /CDrawable_GetSize", r.err)
        # Twin_A has the same signature; the field keeps the one it had.
        self.assertIn("twin: /Twin_B", r.err)
        self.assertIn("description, 3 field comment(s)", r.err)
        self.assertNotIn("WARN", r.err)
        # The named type itself is untouched: C text cannot say __thiscall or name the parameters.
        named = self.detail("/CDrawable_GetSize")
        self.assertEqual(named["callingConvention"], "__thiscall")
        self.assertEqual([p["name"] for p in named["parameters"]], ["self", "out"])

    def test_a_dropped_slot_keeps_the_rest_and_names_the_lost_comment(self):
        r = self.ok("datatype", "edit", *self.f, "--path", "/VT", "--definition",
                    "struct VT { void (*getSize)(struct CDrawable *, int *); int (*twin)(int); };")
        self.assertEqual(self.fields(), [("getSize", "CDrawable_GetSize *", "slot 0"), ("twin", "Twin_B *", "slot 1")])
        self.assertIn("1 comment(s) of '/VT' were dropped", r.err)
        self.assertIn(": x.", r.err)

    def test_new_fields(self):
        r = self.ok("datatype", "edit", *self.f, "--path", "/VT", "--definition",
                    "struct VT { void (*getSize)(struct CDrawable *, int *); int (*twin)(int); int x;"
                    " void (*fresh)(struct CDrawable *, int *); int (*amb)(int); long (*novel)(long); };")
        types = {name: typ for name, typ, _ in self.fields()}
        # Exactly one named function type has this signature: use it.
        self.assertEqual(types["fresh"], "CDrawable_GetSize *")
        # Two do (Twin_A, Twin_B) or none does: a generated type, and it is reported.
        self.assertRegex(types["amb"], r"^_func_\d+ \*$")
        self.assertRegex(types["novel"], r"^_func_\d+ \*$")
        self.assertNotEqual(types["amb"], types["novel"])
        self.assertIn("anonymous nested types are named", r.err)
        self.assertEqual(len(self.generated()) // 2, 2, self.generated())  # each with its pointer

    def test_a_changed_signature_is_a_new_type_not_an_edit_of_the_named_one(self):
        self.ok("datatype", "edit", *self.f, "--path", "/VT", "--definition",
                "struct VT { int (*getSize)(struct CDrawable *); int (*twin)(int); int x; };")
        self.assertRegex(self.fields()[0][1], r"^_func_\d+ \*$")
        self.assertEqual(self.detail("/CDrawable_GetSize")["returnType"], "void")

    def test_replace_fields_keeps_comments_by_name_and_the_description(self):
        r = self.ok("datatype", "edit", *self.f, "--path", "/VT", "--replace-fields", "--add-fields", json.dumps([
            {"name": "x", "type": "long"}, {"name": "twin", "type": "Twin_A *", "comment": "now A"}]))
        self.assertEqual(self.fields(), [("x", "long", "the x"), ("twin", "Twin_A *", "now A")])
        self.assertEqual(self.detail()["description"], "provenance of VT")
        self.assertIn("1 field comment(s)", r.err)
        self.assertIn("dropped", r.err)  # getSize is gone, and so is its comment

    def test_a_new_description_wins(self):
        self.ok("datatype", "edit", *self.f, "--path", "/VT", "--definition", self.VT, "--description", "rewritten")
        self.assertEqual(self.detail()["description"], "rewritten")

    def test_replace_keeps_them_too(self):
        r = self.ok("datatype", "replace", *self.f, "--kind", "struct", "--name", "VT", "--definition", self.VT)
        self.assertEqual(self.fields(), [("getSize", "CDrawable_GetSize *", "slot 0"),
                                         ("twin", "Twin_B *", "slot 1"), ("x", "int", "the x")])
        self.assertEqual(self.detail()["description"], "provenance of VT")
        self.assertIn("carried over", r.err)

    def test_enum_entry_comments_survive_a_definition(self):
        self.ok("datatype", "create", *self.f, "--kind", "enum", "--name", "Kind", "--enum-size", "4",
                "--entries", json.dumps([{"name": "A", "value": 1, "comment": "first"}, {"name": "B", "value": 2}]))
        self.ok("datatype", "edit", *self.f, "--path", "/Kind", "--definition", "enum Kind { A = 1, B = 2, C = 3 };")
        entries = {e["name"]: e.get("comment") for e in self.detail("/Kind")["entries"]}
        self.assertEqual(entries, {"A": "first", "B": None, "C": None})
