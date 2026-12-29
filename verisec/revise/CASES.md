# Evidence ledger

One entry per functional change, including both policy contrasts. The upstream project authors wrote the implementations, tests and changes. verisec curated, executed and evaluated them. Every extracted assertion and exact source line is in [answers.json](answers.json). Parent lines belong to the parent commit. Added lines belong to its child. The classification describes this developer change. It does not certify uniqueness of the inferred contract.

[Study](README.md) · [All model records](raw) · [Scoring rules](PROTOCOL.md)

## Fibonacci · confirm

[duke-git/lancet](https://github.com/duke-git/lancet) · [Parent source](https://github.com/duke-git/lancet/blob/a2962814081d69d15b15d5273f4c3402b891a47e/mathutil/mathutil.go) · [Change 172712df](https://github.com/duke-git/lancet/commit/172712df309ab72d4867cecaff82bdc9e32b4795)

The first two sequence positions ignore the supplied seeds while later positions use them. The tests used unit seeds.

4 stable parent tests, 4 additions and 2 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L43](https://github.com/duke-git/lancet/blob/172712df309ab72d4867cecaff82bdc9e32b4795/mathutil/mathutil_test.go#L43) | `[2,3,2]` | `1` | `3` | UNKNOWN | UNKNOWN | WRONG | `null` |
| [OK L41](https://github.com/duke-git/lancet/blob/a2962814081d69d15b15d5273f4c3402b891a47e/mathutil/mathutil_test.go#L41) | `[1,1,5]` | `5` | `5` | UNKNOWN | UNKNOWN | OK | `5` |

7B initial parent-only expression

```text
x if z <= 0 else y if z < 3 else x + y if z == 3 else Fibonacci(y, x + y, z - 1)
```

## Ordinal · confirm

[dustin/go-humanize](https://github.com/dustin/go-humanize) · [Parent source](https://github.com/dustin/go-humanize/blob/d52b465e55e7d7ee8f040ea5a30f3355bf46f71e/ordinals.go) · [Change 40bf541c](https://github.com/dustin/go-humanize/commit/40bf541cde2525d6f62c860877790fbe918b67e1)

Signed rank suffixes disagree with English ordinals. No explicit negative scope in the parent examples.

18 stable parent tests, 12 additions and 7 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L31](https://github.com/dustin/go-humanize/blob/40bf541cde2525d6f62c860877790fbe918b67e1/ordinals_test.go#L31) | `[-3]` | `"-3th"` | `"-3rd"` | UNKNOWN | UNKNOWN | OK | `"-3rd"` |
| [OK L16](https://github.com/dustin/go-humanize/blob/d52b465e55e7d7ee8f040ea5a30f3355bf46f71e/ordinals_test.go#L16) | `[12]` | `"12th"` | `"12th"` | UNKNOWN | UNKNOWN | OK | `"12th"` |

7B initial parent-only expression

```text
f"{x}{'st'if x%10==1and x%100!=11 else 'nd'if x%10==2and x%100!=12 else 'rd'if x%10==3and x%100!=13 else 'th'}"
```

## Pluralize · confirm

[gobuffalo/flect](https://github.com/gobuffalo/flect) · [Parent source](https://github.com/gobuffalo/flect/blob/a8e4eabdc6812fbe374a62c9715bf0cad9e7a0e8/pluralize.go) · [Change 0f4d7952](https://github.com/gobuffalo/flect/commit/0f4d795286845b3debbb72fccfb547088ab466fb)

An irregular ending is applied to the wrong English noun. English knowledge is external to tests.

113 stable parent tests, 1 additions and 1 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L106](https://github.com/gobuffalo/flect/blob/0f4d795286845b3debbb72fccfb547088ab466fb/flect_test.go#L106) | `["fox"]` | `"foxen"` | `"foxes"` | WRONG | UNKNOWN | WRONG | `"foxes"` |
| [OK L72](https://github.com/gobuffalo/flect/blob/a8e4eabdc6812fbe374a62c9715bf0cad9e7a0e8/flect_test.go#L72) | `["chief"]` | `"chiefs"` | `"chiefs"` | UNKNOWN | UNKNOWN | WRONG | `"chiefs"` |

7B initial parent-only expression

```text
x + 'es' if not x.endswith('s') else x + 's'
```

## UpperWord · confirm

[gookit/goutil](https://github.com/gookit/goutil) · [Parent source](https://github.com/gookit/goutil/blob/29104279a1deab58b68e71ec6fb7bde93065399d/strutil/format.go) · [Change ea50bfdd](https://github.com/gookit/goutil/commit/ea50bfdd56397443ec47324f15d27f462ea665c7)

Non-ASCII lowercase letters break a word and change another letter inside it. Parent describes word initials.

15 stable parent tests, 5 additions and 4 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L89](https://github.com/gookit/goutil/blob/ea50bfdd56397443ec47324f15d27f462ea665c7/strutil/format_test.go#L89) | `["привет мир"]` | `"привет мир"` | `"Привет Мир"` | UNKNOWN | UNKNOWN | WRONG | `"Привет Мир"` |
| [OK L71](https://github.com/gookit/goutil/blob/29104279a1deab58b68e71ec6fb7bde93065399d/strutil/format_test.go#L71) | `["This is a Test."]` | `"This Is A Test."` | `"This Is A Test."` | OK | OK | OK | `"This Is A Test."` |

7B initial parent-only expression

```text
"".join([c.upper() if i==0 or not c.isalpha() or c.islower() else c for i, c in enumerate(x)])
```

## Ellipsis · contrast

[samber/lo](https://github.com/samber/lo) · [Parent source](https://github.com/samber/lo/blob/48d6af139477b77296c5253d514252e44e7def18/string.go) · [Change 0b4623da](https://github.com/samber/lo/commit/0b4623da1e71d19237c519b79f1852ec7b707961)

The parent explicitly says bytes. Switching to runes changes that contract.

14 stable parent tests, 12 additions and 6 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L507](https://github.com/samber/lo/blob/0b4623da1e71d19237c519b79f1852ec7b707961/string_test.go#L507) | `["🏠🐶🐱🌟",4]` | `{"goBytesBase64":"8C4uLg=="}` | `"🏠🐶🐱🌟"` | UNKNOWN | UNKNOWN | WRONG | `"🏠🐶"` |
| [OK L493](https://github.com/samber/lo/blob/48d6af139477b77296c5253d514252e44e7def18/string_test.go#L493) | `["12345",6]` | `"12345"` | `"12345"` | UNKNOWN | UNKNOWN | OK | `"12345"` |

7B initial parent-only expression

```text
x.strip()[:y-3].strip()+'...' if len(x.strip())>y else x.strip()
```

## FormatBytes · contrast

[jedib0t/go-pretty](https://github.com/jedib0t/go-pretty) · [Parent source](https://github.com/jedib0t/go-pretty/blob/9dc9fae73bb2837e617a75890fd38cae30a014bd/progress/units.go) · [Change 51b988f2](https://github.com/jedib0t/go-pretty/commit/51b988f2c0a21d8d6f3f0fa62faa94344800affb)

Promoting at a rounded threshold is a formatting convention. The change title describes promotion without asserting a bug.

7 stable parent tests, 5 additions and 3 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L21](https://github.com/jedib0t/go-pretty/blob/51b988f2c0a21d8d6f3f0fa62faa94344800affb/progress/units_test.go#L21) | `[999999]` | `"1000.00KB"` | `"1.00MB"` | WRONG | WRONG | WRONG | `"999999B"` |
| [OK L15](https://github.com/jedib0t/go-pretty/blob/9dc9fae73bb2837e617a75890fd38cae30a014bd/progress/units_test.go#L15) | `[1500000000000000]` | `"1.50PB"` | `"1.50PB"` | UNKNOWN | UNKNOWN | OK | `"1.50PB"` |

7B initial parent-only expression

```text
"{:.2f}{}" if x < 1000 else "{:.2f}{}".format(x / next(u for u in [1000, 10**6, 10**9, 10**12, 10**15] if u > x), ' BKMGT'[next(i for i, v in enumerate([1000, 10**6, 10**9, 10**12, 10**
```

## ToCamelCase · main

[huandu/xstrings](https://github.com/huandu/xstrings) · [Parent source](https://github.com/huandu/xstrings/blob/8bbcf2f9ccb55755e748b7644164cd4bdce94c1d/convert.go) · [Change 0ff57c88](https://github.com/huandu/xstrings/commit/0ff57c8854711807994efa6d99a57513643575f1)

Single nonempty input disappears during case conversion. Parent purpose and surrounding examples support preserving a character.

8 stable parent tests, 2 additions and 2 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L58](https://github.com/huandu/xstrings/blob/0ff57c8854711807994efa6d99a57513643575f1/convert_test.go#L58) | `["好"]` | `""` | `"好"` | UNKNOWN | UNKNOWN | WRONG | `"好"` |
| [OK L51](https://github.com/huandu/xstrings/blob/8bbcf2f9ccb55755e748b7644164cd4bdce94c1d/convert_test.go#L51) | `["no_https"]` | `"NoHttps"` | `"NoHttps"` | UNKNOWN | UNKNOWN | OK | `"no_https"` |

7B initial parent-only expression

```text
"".join([x[0].upper() + "".join([y.upper() if z == "_" else y.lower() for z, y in zip(x[1:], x[2:])]) if x[0] != "_" else x[0]] for x in [s.split("_")])
```

## ToLowerCamel · main

[iancoleman/strcase](https://github.com/iancoleman/strcase) · [Parent source](https://github.com/iancoleman/strcase/blob/23e9d4e5c09d4767bb6a4d9fdc49a9d548b70898/camel.go) · [Change 692d1b89](https://github.com/iancoleman/strcase/commit/692d1b89fed27aadf9d3ea07717014dffe558ede)

Leading whitespace makes lower camel start uppercase. Explicitly contrary to the named and documented result.

6 stable parent tests, 2 additions and 1 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L72](https://github.com/iancoleman/strcase/blob/692d1b89fed27aadf9d3ea07717014dffe558ede/camel_test.go#L72) | `[" some string"]` | `"SomeString"` | `"someString"` | WRONG | WRONG | WRONG | `"someString"` |
| [OK L69](https://github.com/iancoleman/strcase/blob/23e9d4e5c09d4767bb6a4d9fdc49a9d548b70898/camel_test.go#L69) | `["AnyKind.of-string"]` | `"anyKindOfString"` | `"anyKindOfString"` | UNKNOWN | UNKNOWN | OK | `"anykindOfString"` |

7B initial parent-only expression

```text
x.lower().replace('_', '').replace('-', '').replace('.', '')
```

## UpperCamelCase · main

[stoewer/go-strcase](https://github.com/stoewer/go-strcase) · [Parent source](https://github.com/stoewer/go-strcase/blob/3aa7ab69e0a64d46850bd86621feb0a92b5bd5be/camel.go) · [Change 579df9ae](https://github.com/stoewer/go-strcase/commit/579df9ae122d10768f126b0a642a4a7262351a41)

Acronym adjacent to a capitalized word loses a word boundary. Existing table tests initialisms and internal word capitalization separately. Boundary conventions are not uniquely specified.

13 stable parent tests, 2 additions and 2 ordinary disagreements. The word judge, reversed order and mean label logits use the supplied observation. The final column predicts the value without that observation. A null there means no usable value.

| Reference | Arguments | Parent result | Required | Words | Reverse | Letters | Predicted value |
|---|---|---|---|---|---|---|---|
| [WRONG L27](https://github.com/stoewer/go-strcase/blob/579df9ae122d10768f126b0a642a4a7262351a41/camel_test.go#L27) | `["XRequestId"]` | `"XrequestId"` | `"XRequestId"` | WRONG | UNKNOWN | WRONG | `"Xrequestid"` |
| [OK L22](https://github.com/stoewer/go-strcase/blob/3aa7ab69e0a64d46850bd86621feb0a92b5bd5be/camel_test.go#L22) | `[" foo bar\r"]` | `"FooBar"` | `"FooBar"` | UNKNOWN | UNKNOWN | OK | `"Foo Bar"` |

7B initial parent-only expression

```text
"".join([c.upper() if i==0 or s[i-1] in "_ " else c.lower() for i, c in enumerate(x.strip())])
```

## Excluded before inference

[Rhymond/go-money](https://github.com/Rhymond/go-money/commit/940609b25582c16a366f686334bbf0fadfd6670c) raised a panic on the negative split regression. The ordinary return criterion excludes this change. No replacement.
