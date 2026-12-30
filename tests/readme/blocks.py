"""Writes every C# block of README.md as a method of its own, so that the compiler reads them (readme.csproj)."""
import pathlib
import re
import sys

readme, out = map(pathlib.Path, sys.argv[1:])
usings, methods, number, block = set(), [], 0, None
for at, line in enumerate(readme.read_text(encoding="utf-8").splitlines(), 1):
    if block is None:
        if line.strip() == "```csharp":
            number, block = number + 1, [f'#line {at + 1} "{readme.resolve().as_posix()}"']
    elif line.strip() == "```":
        text = "\n".join(block)
        is_type = re.search(r"^(public|internal) .*\b(class|record|interface)\b", text, re.M)
        methods.append((text if is_type else f"    async Task Block{number}()\n    {{\n{text}\n    }}") + "\n#line default")
        block = None
    elif re.fullmatch(r"using [\w.]+;.*", line):
        usings.add(line.split(";")[0] + ";")
        block.append("")  # keeps the line numbers
    else:
        block.append(line)
if not methods:
    sys.exit("no C# blocks found in " + str(readme))
out.write_text("\n".join(sorted(usings)) + "\nnamespace Readme;\npartial class Blocks\n{\n" + "\n".join(methods) + "\n}\n",
               encoding="utf-8")
