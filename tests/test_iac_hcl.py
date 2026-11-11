"""The HCL parser added to aws_codetocloud for the multi-cloud IaC checks (P1.3).

A parser that guesses produces a scanner that guesses, so: a literal is parsed, anything
else is ``Unresolved`` with its text, and text it cannot walk raises (the caller reports a
coverage gap). And a parser that rejects valid HCL turns a clean repository into an
incomplete gate, so every ``.tf`` file in this repository must parse.
"""
import glob
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import aws_codetocloud as C                                    # noqa: E402

TF = r'''
terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}
locals { env = "prod" }
# a { brace in a comment
/* and { in a block comment } */
resource "azurerm_storage_account" "sa" {
  name                = "acme${local.env}"
  resource_group_name = azurerm_resource_group.rg.name
  min_tls_version     = "TLS1_0"   # trailing comment
  account_tier        = "Standard"
  enabled             = true
  count               = var.n > 0 ? 1 : 0
  tags                = { owner = "x", "cost-center" = "1" }
  ips                 = ["1.2.3.4", "5.6.7.8"]
  mixed               = ["1.2.3.4", var.ip]
  joined              = ["a"] + ["b"]
  each_list           = [for x in var.y : x]
  braces              = "a}b{c"
  escaped             = "say \"hi\" $${literal}"
  nested_quote        = "${join(",", var.parts)}"
  number              = 42
  negative            = -1.5
  nothing             = null
  network_rules {
    default_action = "Allow"
  }
  dynamic "blob_properties" {
    for_each = var.x
    content {
      versioning_enabled = true
    }
  }
  policy = <<EOT
{"a": "}"}
EOT
  indented = <<-EOT
    line one
      line two
    EOT
}
resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name     = "a"
    priority = 100
  }
  security_rule {
    name     = "b"
    priority = 200
  }
  lifecycle { ignore_changes = [tags] }
}
'''


@pytest.fixture(scope="module")
def blocks():
    return C.parse_tf(TF, "main.tf")


def test_blocks_and_their_lines(blocks):
    assert [(b.kind, b.labels, b.line) for b in blocks] == [
        ("terraform", (), 2), ("locals", (), 7),
        ("resource", ("azurerm_storage_account", "sa"), 10),
        ("resource", ("azurerm_network_security_group", "nsg"), 45)]


def test_literals_are_values(blocks):
    b = blocks[2].body
    assert b["min_tls_version"] == "TLS1_0" and b["enabled"] is True
    assert b["tags"] == {"owner": "x", "cost-center": "1"}
    assert b["ips"] == ["1.2.3.4", "5.6.7.8"]
    assert b["braces"] == "a}b{c" and b["escaped"] == 'say "hi" ${literal}'
    assert b["number"] == 42 and b["negative"] == -1.5 and b["nothing"] is None
    assert b["policy"] == '{"a": "}"}'
    assert b["indented"] == "line one\n  line two"
    assert blocks[0].body["required_providers"][0]["azurerm"]["version"] == "~> 4.0"


@pytest.mark.parametrize("key", ["name", "resource_group_name", "count", "mixed", "joined",
                                 "each_list", "nested_quote"])
def test_anything_but_a_literal_is_unresolved_and_keeps_its_text(blocks, key):
    v = blocks[2].body[key]
    assert isinstance(v, C.Unresolved) and str(v)


def test_nested_blocks_repeat_and_a_dynamic_block_is_unresolved(blocks):
    sa, nsg = blocks[2].body, blocks[3].body
    assert isinstance(sa["network_rules"], C.Blocks)
    assert sa["network_rules"][0]["default_action"] == "Allow"
    assert isinstance(sa["blob_properties"], C.Unresolved)
    assert [r["priority"] for r in nsg["security_rule"]] == [100, 200]
    assert nsg["lifecycle"][0]["ignore_changes"] == C.Unresolved("[tags]")


def test_references(blocks):
    assert C.tf_reference(blocks[2].body["resource_group_name"]) == \
        ("azurerm_resource_group", "rg", "name")
    assert C.tf_reference(C.Unresolved('"${google_container_cluster.c.name}"')) == \
        ("google_container_cluster", "c", "name")
    assert C.tf_reference(C.Unresolved("aws_s3_bucket.b[0].id")) == ("aws_s3_bucket", "b", "id")
    for not_a_ref in ("var.x", "local.y", "data.a.b.c", "module.m.out", "each.value.id",
                      'format("%s", x.y.z)', "x.y.z + 1"):
        assert C.tf_reference(C.Unresolved(not_a_ref)) is None, not_a_ref
    assert C.tf_reference("a.b.c") is None            # a literal string is not a reference


@pytest.mark.parametrize("text", [
    'resource "a" "b" {\n  x = 1\n',                      # never closed
    'resource "a" "b" {\n  stray\n}\n',                    # neither attribute nor block
    'x = 1\n',                                             # attribute outside any block
    'resource "a" "b" {\n  x = "unterminated\n}\n',       # string runs off its line
    'resource "a" "b" {\n  x = (1\n}\n',                   # expression never closed
    'resource "a" "b" {\n  p = <<EOF\nno end\n}\n',        # heredoc never closed
    '/* open comment\nresource "a" "b" {}\n',              # comment never closed
])
def test_text_that_cannot_be_walked_raises(text):
    with pytest.raises(C.HclError):
        C.parse_tf(text)


def test_the_brace_walker_is_shared_and_the_aws_extractor_is_unchanged():
    text = 'resource "aws_s3_bucket" "b" {\n  bucket = "x}y"\n}\nresource "aws_iam_role" "r" {}\n'
    res = C._scan_tf_blocks(text, "m.tf")
    assert [(r.resource_type, r.physical_name) for r in res] == \
        [("aws_s3_bucket", "x}y"), ("aws_iam_role", None)]
    assert C._balanced("{ a { b } c } d", 0) == " a { b } c "
    assert C._balanced("{ never", 0) == " never"


def test_every_terraform_file_in_this_repository_parses():
    """A false gap is a broken gate: valid HCL the parser rejects would turn a clean
    repository's scan into an incomplete evaluation (exit 2)."""
    files = [f for f in glob.glob(os.path.join(ROOT, "**", "*.tf"), recursive=True)
             if os.sep + "node_modules" + os.sep not in f and os.sep + ".terraform" not in f]
    assert files, "found no Terraform to parse, so this proves nothing"
    bad = {}
    for f in files:
        try:
            C.parse_tf(open(f, encoding="utf-8").read(), f)
        except C.HclError as e:
            bad[os.path.relpath(f, ROOT)] = str(e)
    assert bad == {}
