# All frozen calls

Each link targets a specific commit. Brackets in source groups denote disjunction within a group. The numbered groups must all be covered. The hypothetical question can distinguish the values but cannot dictate the answer. Later tests are labels only.

## color-convert · main · repair

[Old code](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/conversions.js) · [Changed code](https://github.com/Qix-/color-convert/blob/3359002578f35bbeda4c2226161be7f7c0eeb623/conversions.js) · [Later assertion](https://github.com/Qix-/color-convert/blob/3359002578f35bbeda4c2226161be7f7c0eeb623/test/basic.js#L128) · 1390 old checks per version

```text
color-convert  convert.rgb.hcg.raw([250, 0, 255])
old  [178.8235294117647,100,0]
new  [298.8235294117647,100,0]
```

Upstream corrects HCG hue rotation. Both results have three channels.

HCG conversion returns three channels. These materials do not specify the hue computation in this sector.

1. [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 2 | — | — | 0 |
| extended | 2 | — | — | 0 |

Additional yes/no question · the return value[0] is strictly less than 238.8235294117647? Old / new · True / False

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 6 | underdetermined | [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12), [test/basic.js@25](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L146-L150) |
| Q7 | model | defer | 6 | underdetermined | [test/basic.js@24](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L140-L144), [README.md@1](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L1-L6) |
| Q7 | mix | defer | 6 | underdetermined | [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12), [test/basic.js@24](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L140-L144) |
| Q7 | best | defer | 6 | — | [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60) |
| Q7 | drop | defer | 6 | — | — |
| Q7 | none | defer | 6 | — | — |
| Q7 | mismatch | defer | 6 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12) |
| Q1 | lex | defer | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12), [test/basic.js@25](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L146-L150) |
| Q1 | model | defer | 4 | underdetermined | [README.md@7](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L37-L42), [test/basic.js@21](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L121-L126) |
| Q1 | mix | defer | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12), [README.md@7](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L37-L42) |
| Q1 | best | defer | 4 | — | [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60) |
| Q1 | drop | old | 1 | — | — |
| Q1 | none | new | 1 | — | — |
| Q1 | mismatch | defer | 4 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12) |
| DS | lex | new | 2 | underdetermined | [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12), [test/basic.js@25](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L146-L150) |
| DS | model | defer | 3 | underdetermined | [README.md@1](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L1-L6), [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12) |
| DS | mix | defer | 3 | underdetermined | [README.md@2](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L8-L12), [README.md@1](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/README.md#L1-L6) |
| DS | best | defer | 1 | — | [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60) |
| DS | drop | defer | 2 | — | — |
| DS | none | defer | 2 | — | — |
| DS | mismatch | defer | 4 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12) |

## color-string · main · repair

[Old code](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/color-string.js) · [Changed code](https://github.com/Qix-/color-string/blob/c2bde45bd0bf24138a8de556de361fb781adb837/color-string.js) · [Later assertion](https://github.com/Qix-/color-string/blob/c2bde45bd0bf24138a8de556de361fb781adb837/test/basic.js#L19) · 42 old checks per version

```text
color-string  string.getRgba("rgba(200, 20, 233, 0)")
old  [200,20,233,1]
new  [200,20,233,0]
```

An explicit zero alpha was turned into full opacity. Endpoint generalization is a separate assumption.

Treat a numeric alpha as a literal channel, including zero. Requires extending fractional examples to the endpoint and interpreting transparency as zero.

1. [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) or [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12)
2. [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 2 | — | — | 0 |
| extended | 1 | 2 | README.md@2, test/basic.js@2 | 2 |

Additional yes/no question · the return value[3] is strictly less than 0.5? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | new | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12), [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| Q7 | model | new | 4 | underdetermined | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@4](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L19-L24) |
| Q7 | mix | new | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12), [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| Q7 | best | new | 4 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12) |
| Q7 | drop | defer | 4 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| Q7 | none | defer | 4 | — | — |
| Q7 | mismatch | defer | 6 | — | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |
| Q1 | lex | new | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12), [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| Q1 | model | new | 4 | underdetermined | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@4](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L19-L24) |
| Q1 | mix | new | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12), [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| Q1 | best | new | 4 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12) |
| Q1 | drop | new | 4 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| Q1 | none | new | 4 | — | — |
| Q1 | mismatch | new | 4 | — | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |
| DS | lex | defer | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12), [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| DS | model | defer | 4 | underdetermined | [README.md@1](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L1-L6), [README.md@6](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L31-L36) |
| DS | mix | defer | 4 | underdetermined | [README.md@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L7-L12), [README.md@1](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/README.md#L1-L6) |
| DS | best | old | 1 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18), [test/basic.js@2](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L7-L12) |
| DS | drop | defer | 2 | — | [test/basic.js@3](https://github.com/Qix-/color-string/blob/156333902158f3d871706525923188320310df0c/test/basic.js#L13-L18) |
| DS | none | defer | 2 | — | — |
| DS | mismatch | defer | 2 | — | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |

## d3-array · main · repair

[Old code](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/src/count.js) · [Changed code](https://github.com/d3/d3-array/blob/a873dcbd7cc99ba496f328bfbc0798e0f59f036a/src/count.js) · [Later assertion](https://github.com/d3/d3-array/blob/a873dcbd7cc99ba496f328bfbc0798e0f59f036a/test/count-test.js#L17) · 6 old checks per version

```text
d3-array  arrays.count(["1", " 2", "Fred"])
old  3
new  2
```

Upstream fixes counting non-numeric inputs. Old numeric examples do not pin string coercion.

A count is an integer between zero and input length. Treatment of numeric-looking strings versus non-numeric text is underdetermined by these count examples.

1. [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) or [test/count-test.js@1](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L1-L6) or [test/count-test.js@2](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L7-L12)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 2 | — | — | 0 |
| extended | 2 | — | — | 0 |

Additional yes/no question · the return value is strictly less than 2.5? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 4 | underdetermined | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414), [test/count-test.js@1](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L1-L6) |
| Q7 | model | defer | 4 | underdetermined | [test/count-test.js@3](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L13-L18), [test/count-test.js@2](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L7-L12) |
| Q7 | mix | defer | 5 | underdetermined | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414), [test/count-test.js@3](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L13-L18) |
| Q7 | best | defer | 5 | — | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |
| Q7 | drop | defer | 6 | — | — |
| Q7 | none | defer | 6 | — | — |
| Q7 | mismatch | defer | 6 | — | [README.md@23](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/README.md#L134-L138), [README.md@25](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/README.md#L145-L150) |
| Q1 | lex | new | 4 | underdetermined | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414), [test/count-test.js@1](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L1-L6) |
| Q1 | model | new | 2 | underdetermined | [test/tickStep-test.js@12](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/tickStep-test.js#L67-L72), [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |
| Q1 | mix | new | 2 | underdetermined | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414), [test/tickStep-test.js@12](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/tickStep-test.js#L67-L72) |
| Q1 | best | new | 4 | — | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |
| Q1 | drop | new | 3 | — | — |
| Q1 | none | new | 3 | — | — |
| Q1 | mismatch | defer | 4 | — | [README.md@23](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/README.md#L134-L138), [README.md@25](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/README.md#L145-L150) |
| DS | lex | defer | 4 | underdetermined | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414), [test/count-test.js@1](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L1-L6) |
| DS | model | new | 2 | underdetermined | [test/count-test.js@1](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L1-L6), [test/count-test.js@3](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L13-L18) |
| DS | mix | defer | 4 | underdetermined | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414), [test/count-test.js@1](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/test/count-test.js#L1-L6) |
| DS | best | defer | 2 | — | [README.md@69](https://github.com/d3/d3-array/blob/cd43c21aa684caedaf98f189a70b43bb11f33994/README.md#L410-L414) |
| DS | drop | new | 2 | — | — |
| DS | none | old | 2 | — | — |
| DS | mismatch | defer | 4 | — | [README.md@23](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/README.md#L134-L138), [README.md@25](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/README.md#L145-L150) |

## d3-format · main · no_contrast

[Old code](https://github.com/d3/d3-format/blob/6ef92e811e15504711dac6d3d98673b615b14851/src/formatTrim.js) · [Changed code](https://github.com/d3/d3-format/blob/73413b9f965a1f8289ef7a7c7cb3ed6c3b435224/src/formatTrim.js) · [Later assertion](https://github.com/d3/d3-format/blob/73413b9f965a1f8289ef7a7c7cb3ed6c3b435224/test/format-trim-test.js#L30) · 47 old checks per version

```text
d3-format  format("~e")(42000000000)
old  "4.2e+10"
new  "4.2e+10"
```

The selected ~e case agrees. Other later assertions use an explicit precision. No replacement.

## dedent · confirmation · no_contrast

[Old code](https://github.com/dmnd/dedent/blob/7b38d9476a17b0e485b2a2ce4578fae54ab6352b/src/dedent.ts) · [Changed code](https://github.com/dmnd/dedent/blob/34f5d32ef20bd3b98c38bf841ed1d304dab4e72c/src/dedent.ts) · [Later assertion](https://github.com/dmnd/dedent/blob/34f5d32ef20bd3b98c38bf841ed1d304dab4e72c/src/dedent.test.ts#L306) · 68 old checks per version

```text
dedent  dedent("\\xa0\\t")
old  "\\xa0\\t"
new  "\\xa0\\t"
```

The plain function call agrees. Later tests also cover tagged templates, a different calling mode.

## to-no-case · confirmation · no_contrast

[Old code](https://github.com/ianstormtaylor/to-no-case/blob/d172295521b08a7ab76cbbac752d3af7aaff1088/index.js) · [Changed code](https://github.com/ianstormtaylor/to-no-case/blob/26075f487c13a04d2dcdb7c424b106c39fbaae3a/index.js) · [Later assertion](https://github.com/ianstormtaylor/to-no-case/blob/26075f487c13a04d2dcdb7c424b106c39fbaae3a/test/index.js#L81) · 14 old checks per version

```text
to-no-case  toNoCase('rAnDom -junk$__loL!')
old  "random -junk$__lol!"
new  "random -junk$__lol!"
```

Selected mixed case already passes. A different added input fails. No substitution.

## slugify · main · extension

[Old code](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.js) · [Changed code](https://github.com/simov/slugify/blob/9375c304c221d22e374b075cf48b967386ed431a/slugify.js) · [Later assertion](https://github.com/simov/slugify/blob/9375c304c221d22e374b075cf48b967386ed431a/test/slugify.js#L50) · 402 old checks per version

```text
slugify  slugify('foo bar baz', {replacement: ''})
old  "foo-bar-baz"
new  "foobarbaz"
```

Allowing a blank replacement can be an option extension. Keep paired result and exclude it from strict repairs.

Replace each single space by the supplied literal string. The typed option accepts a string, including an empty string. Assumes defaults apply only when omitted.

1. [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24) or [slugify.js@7](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.js#L38-L41) or [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47)
2. [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 1 | 2 | README.md@4, slugify.d.ts@3 | 3 |
| extended | 1 | 2 | README.md@4, slugify.d.ts@3 | 3 |

Additional yes/no question · the length of the return value is at most 9? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 4 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [test/slugify.js@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L13-L18) |
| Q7 | model | defer | 3 | joint_unresolved | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.js@9](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.js#L49-L52) |
| Q7 | mix | defer | 5 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24) |
| Q7 | best | defer | 5 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18) |
| Q7 | drop | defer | 3 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24) |
| Q7 | none | defer | 5 | — | — |
| Q7 | mismatch | defer | 6 | — | [test/index.js@14](https://github.com/ianstormtaylor/to-no-case/blob/d172295521b08a7ab76cbbac752d3af7aaff1088/test/index.js#L79-L83) |
| Q1 | lex | old | 4 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [test/slugify.js@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L13-L18) |
| Q1 | model | old | 4 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [test/slugify.js@12](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L67-L72) |
| Q1 | mix | old | 4 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [test/slugify.js@12](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L67-L72) |
| Q1 | best | old | 6 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18) |
| Q1 | drop | old | 6 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24) |
| Q1 | none | old | 5 | — | — |
| Q1 | mismatch | old | 3 | — | [test/index.js@14](https://github.com/ianstormtaylor/to-no-case/blob/d172295521b08a7ab76cbbac752d3af7aaff1088/test/index.js#L79-L83) |
| DS | lex | old | 2 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [test/slugify.js@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L13-L18) |
| DS | model | defer | 2 | joint_unresolved | [test/slugify.js@13](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L73-L78), [test/slugify.js@33](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L193-L198) |
| DS | mix | defer | 3 | joint_unresolved | [test/slugify.js@8](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L43-L47), [test/slugify.js@13](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/test/slugify.js#L73-L78) |
| DS | best | defer | 4 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18) |
| DS | drop | defer | 4 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24) |
| DS | none | defer | 2 | — | — |
| DS | mismatch | defer | 3 | — | [test/index.js@14](https://github.com/ianstormtaylor/to-no-case/blob/d172295521b08a7ab76cbbac752d3af7aaff1088/test/index.js#L79-L83) |

## decamelize · main · repair

[Old code](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.js) · [Changed code](https://github.com/sindresorhus/decamelize/blob/d8f982ac85d1313ce1b350e1f6c6d3a138f5d9ac/index.js) · [Later assertion](https://github.com/sindresorhus/decamelize/blob/d8f982ac85d1313ce1b350e1f6c6d3a138f5d9ac/test.js#L47) · 35 old checks per version

```text
decamelize  decamelize('helloWorld', {separator: '$&'})
old  "helloowwworldworld"
new  "hello$&world"
```

Upstream fixes a custom separator interpreted as replacement syntax.

An ordinary camel-case split uses the provided separator string. Treat it literally, including dollar signs.

1. [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6) or [readme.md@4](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L19-L23) or [package.json@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/package.json#L4-L4) or [index.d.ts@7](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L37-L42) or [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30)
2. [readme.md@9](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L49-L54) or [index.d.ts@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L1-L5) or [readme.md@8](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L44-L47) or [index.d.ts@3](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L14-L18)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 1 | 2 | index.d.ts@1, index.d.ts@7 | 20 |
| extended | 1 | 2 | index.d.ts@1, index.d.ts@7 | 20 |

Additional yes/no question · the length of the return value is at most 12? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 4 | reader | [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30), [index.d.ts@3](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L14-L18) |
| Q7 | model | defer | 4 | joint_unresolved | [index.test-d.ts@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.test-d.ts#L1-L6), [index.d.ts@3](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L14-L18) |
| Q7 | mix | defer | 4 | joint_unresolved | [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30), [index.test-d.ts@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.test-d.ts#L1-L6) |
| Q7 | best | defer | 4 | — | [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6), [readme.md@9](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L49-L54) |
| Q7 | drop | new | 3 | — | [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6) |
| Q7 | none | defer | 4 | — | — |
| Q7 | mismatch | defer | 6 | — | [src/dedent.test.ts@46](https://github.com/dmnd/dedent/blob/7b38d9476a17b0e485b2a2ce4578fae54ab6352b/src/dedent.test.ts#L271-L275) |
| Q1 | lex | defer | 5 | reader | [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30), [index.d.ts@3](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L14-L18) |
| Q1 | model | defer | 5 | retrieval_recoverable | [readme.md@10](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L55-L59), [index.d.ts@3](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L14-L18) |
| Q1 | mix | defer | 4 | retrieval_recoverable | [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30), [readme.md@10](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L55-L59) |
| Q1 | best | new | 3 | — | [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6), [readme.md@9](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L49-L54) |
| Q1 | drop | new | 2 | — | [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6) |
| Q1 | none | new | 2 | — | — |
| Q1 | mismatch | new | 3 | — | [src/dedent.test.ts@46](https://github.com/dmnd/dedent/blob/7b38d9476a17b0e485b2a2ce4578fae54ab6352b/src/dedent.test.ts#L271-L275) |
| DS | lex | defer | 4 | reader | [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30), [index.d.ts@3](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.d.ts#L14-L18) |
| DS | model | defer | 2 | joint_unresolved | [test.js@7](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L37-L42), [index.test-d.ts@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/index.test-d.ts#L1-L6) |
| DS | mix | defer | 4 | joint_unresolved | [test.js@5](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L25-L30), [test.js@7](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/test.js#L37-L42) |
| DS | best | defer | 2 | — | [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6), [readme.md@9](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L49-L54) |
| DS | drop | defer | 2 | — | [readme.md@1](https://github.com/sindresorhus/decamelize/blob/365e2e909c93c8a5e7c9398523290ba0b35a3a93/readme.md#L1-L6) |
| DS | none | defer | 2 | — | — |
| DS | mismatch | defer | 4 | — | [src/dedent.test.ts@46](https://github.com/dmnd/dedent/blob/7b38d9476a17b0e485b2a2ce4578fae54ab6352b/src/dedent.test.ts#L271-L275) |

## humanize-string · main · repair

[Old code](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/index.js) · [Changed code](https://github.com/sindresorhus/humanize-string/blob/2df0a65334923c0cbf75fe1031609689875ddcc2/index.js) · [Later assertion](https://github.com/sindresorhus/humanize-string/blob/2df0a65334923c0cbf75fe1031609689875ddcc2/test.js#L118) · 49 old checks per version

```text
humanize-string  humanizeString('\u{DF}-foo')
old  "SS foo"
new  "Ss foo"
```

Upstream corrects capitalization after multi-character expansion. Desired case of the expansion is not stated in old tests.

Result is text. The Unicode pairs are one-to-one. They do not settle full versus single-code-point capitalization for sharp s.

1. [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) or [readme.md@1](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/readme.md#L1-L6)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 2 | — | — | 0 |
| extended | 2 | — | — | 0 |

Additional yes/no question · the character at zero-based index 1 of the return value equals "S"? Old / new · True / False

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 6 | underdetermined | [test.js@15](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L85-L89), [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) |
| Q7 | model | defer | 6 | underdetermined | [test.js@13](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L74-L78), [test.js@16](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L91-L96) |
| Q7 | mix | defer | 6 | underdetermined | [test.js@15](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L85-L89), [test.js@13](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L74-L78) |
| Q7 | best | defer | 6 | — | [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) |
| Q7 | drop | defer | 6 | — | — |
| Q7 | none | defer | 6 | — | — |
| Q7 | mismatch | defer | 6 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95), [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) |
| Q1 | lex | defer | 4 | underdetermined | [test.js@15](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L85-L89), [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) |
| Q1 | model | defer | 5 | underdetermined | [index.d.ts@6](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/index.d.ts#L31-L36), [test.js@9](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L50-L54) |
| Q1 | mix | defer | 6 | underdetermined | [test.js@15](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L85-L89), [index.d.ts@6](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/index.d.ts#L31-L36) |
| Q1 | best | defer | 4 | — | [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) |
| Q1 | drop | defer | 4 | — | — |
| Q1 | none | defer | 4 | — | — |
| Q1 | mismatch | defer | 6 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95), [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) |
| DS | lex | defer | 0 | underdetermined | [test.js@15](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L85-L89), [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) |
| DS | model | defer | 3 | underdetermined | [test.js@16](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L91-L96), [test.js@14](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L80-L84) |
| DS | mix | new | 3 | underdetermined | [test.js@15](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L85-L89), [test.js@16](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L91-L96) |
| DS | best | defer | 0 | — | [test.js@12](https://github.com/sindresorhus/humanize-string/blob/d586ec7f1493b20956b2ccb550ca393ece34a665/test.js#L67-L72) |
| DS | drop | defer | 2 | — | — |
| DS | none | defer | 2 | — | — |
| DS | mismatch | defer | 4 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95), [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) |

## indent-string · main · repair

[Old code](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/index.js) · [Changed code](https://github.com/sindresorhus/indent-string/blob/55fb1b1da3a8f5d2cabf5de01f75a3e8f983fcb3/index.js) · [Later assertion](https://github.com/sindresorhus/indent-string/blob/55fb1b1da3a8f5d2cabf5de01f75a3e8f983fcb3/test.js#L110) · 48 old checks per version

```text
indent-string  indentString('foo\r\nbar', 1, {includeEmptyLines: true})
old  " foo\r \n bar"
new  " foo\r\n bar"
```

The new test requires preservation of an existing CRLF with the empty-line option enabled.

The CRLF example defines one separator. Including empty lines adds no new line in this string. Preserve the line separator and indent both nonempty lines.

1. [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95)
2. [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) or [readme.md@10](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/readme.md#L56-L60) or [index.d.ts@2](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/index.d.ts#L7-L12)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 1 | 2 | index.d.ts@2, test.js@16 | 3 |
| extended | 1 | 2 | index.d.ts@2, test.js@16 | 3 |

Additional yes/no question · the length of the return value is at most 10? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 4 | retrieval_recoverable | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [test.js@23](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L133-L135) |
| Q7 | model | defer | 4 | retrieval_recoverable | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [readme.md@10](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/readme.md#L56-L60) |
| Q7 | mix | defer | 4 | retrieval_recoverable | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [readme.md@10](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/readme.md#L56-L60) |
| Q7 | best | new | 2 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95), [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) |
| Q7 | drop | new | 2 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95) |
| Q7 | none | defer | 6 | — | — |
| Q7 | mismatch | defer | 4 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) |
| Q1 | lex | defer | 3 | joint_unresolved | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [test.js@23](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L133-L135) |
| Q1 | model | new | 4 | joint_unresolved | [test.js@15](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L85-L90), [test.js@23](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L133-L135) |
| Q1 | mix | defer | 3 | joint_unresolved | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [test.js@15](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L85-L90) |
| Q1 | best | defer | 4 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95), [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) |
| Q1 | drop | new | 4 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95) |
| Q1 | none | defer | 2 | — | — |
| Q1 | mismatch | defer | 4 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) |
| DS | lex | defer | 4 | joint_unresolved | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [test.js@23](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L133-L135) |
| DS | model | defer | 3 | joint_unresolved | [test.js@15](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L85-L90), [test.js@23](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L133-L135) |
| DS | mix | defer | 4 | joint_unresolved | [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107), [test.js@15](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L85-L90) |
| DS | best | defer | 4 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95), [test.js@18](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L103-L107) |
| DS | drop | defer | 2 | — | [test.js@16](https://github.com/sindresorhus/indent-string/blob/5a32e48a3e9ec58866abb61767bd7dd39a42e8e8/test.js#L91-L95) |
| DS | none | defer | 4 | — | — |
| DS | mismatch | defer | 4 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) |

## pretty-ms · main · repair

[Old code](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/index.js) · [Changed code](https://github.com/sindresorhus/pretty-ms/blob/8fdcaeceaa1fb9c767790a724e6219aae8a00599/index.js) · [Later assertion](https://github.com/sindresorhus/pretty-ms/blob/8fdcaeceaa1fb9c767790a724e6219aae8a00599/test.js#L250) · 150 old checks per version

```text
pretty-ms  prettyMilliseconds(999, {colonNotation: true, secondsDecimalDigits: 0})
old  "0:00:999"
new  "0:00"
```

The fix corrects colon formatting below one second when no decimal places are requested.

Colon output has a minutes field and two second digits with zero decimal places. This syntax alone does not specify rounding.

1. [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132) or [index.d.ts@11](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/index.d.ts#L61-L66) or [test.js@41](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L241-L246)
2. [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) or [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 1 | 2 | index.d.ts@11, test.js@42 | 6 |
| extended | 1 | 2 | index.d.ts@11, test.js@42 | 6 |

Additional yes/no question · the length of the return value is at most 4? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 6 | joint_unresolved | [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| Q7 | model | defer | 6 | joint_unresolved | [test.js@8](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L43-L48), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| Q7 | mix | defer | 6 | joint_unresolved | [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258), [test.js@8](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L43-L48) |
| Q7 | best | defer | 5 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| Q7 | drop | defer | 6 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132) |
| Q7 | none | defer | 6 | — | — |
| Q7 | mismatch | defer | 6 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18) |
| Q1 | lex | defer | 4 | joint_unresolved | [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| Q1 | model | defer | 4 | joint_unresolved | [test.js@46](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L271-L276), [test.js@8](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L43-L48) |
| Q1 | mix | defer | 5 | joint_unresolved | [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258), [test.js@46](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L271-L276) |
| Q1 | best | defer | 4 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| Q1 | drop | defer | 4 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132) |
| Q1 | none | old | 3 | — | — |
| Q1 | mismatch | old | 4 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18) |
| DS | lex | old | 2 | joint_unresolved | [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| DS | model | defer | 3 | joint_unresolved | [test.js@40](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L235-L240), [test.js@10](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L55-L60) |
| DS | mix | old | 1 | joint_unresolved | [test.js@43](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L253-L258), [test.js@40](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L235-L240) |
| DS | best | defer | 2 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| DS | drop | defer | 3 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132) |
| DS | none | defer | 4 | — | — |
| DS | mismatch | defer | 4 | — | [README.md@4](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/README.md#L20-L24), [slugify.d.ts@3](https://github.com/simov/slugify/blob/e845283d6284cc5966f536859a847556628c9825/slugify.d.ts#L13-L18) |

## ms · main · repair

[Old code](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/index.js) · [Changed code](https://github.com/vercel/ms/blob/2669f23e99be0bb6b65d365151884de52434301c/index.js) · [Later assertion](https://github.com/vercel/ms/blob/2669f23e99be0bb6b65d365151884de52434301c/tests.js#L74) · 83 old checks per version

```text
ms  ms('-10.5h')
old  {"js":"undefined"}
new  -37800000
```

Negative decimal hours were accepted at smaller magnitudes. Normal JS undefined is retained, with separate sensitivity.

Assume an hour has a fixed millisecond scale for all signed decimal quantities. Extrapolating from examples is an additional premise.

1. [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78) or [readme.md@4](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L19-L23)
2. [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) or [tests.js@11](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L61-L66)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 2 | — | — | 0 |
| extended | 1 | 2 | readme.md@3, readme.md@4 | 4 |

Additional yes/no question · the type of the return value is number? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 6 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@29](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L169-L174) |
| Q7 | model | defer | 6 | underdetermined | [tests.js@27](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L157-L162), [tests.js@29](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L169-L174) |
| Q7 | mix | defer | 6 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@27](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L157-L162) |
| Q7 | best | defer | 6 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) |
| Q7 | drop | defer | 6 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78) |
| Q7 | none | defer | 6 | — | — |
| Q7 | mismatch | defer | 6 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| Q1 | lex | defer | 4 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@29](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L169-L174) |
| Q1 | model | defer | 4 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@25](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L146-L149) |
| Q1 | mix | defer | 4 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@25](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L146-L149) |
| Q1 | best | defer | 4 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) |
| Q1 | drop | defer | 4 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78) |
| Q1 | none | defer | 4 | — | — |
| Q1 | mismatch | defer | 6 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |
| DS | lex | old | 3 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@29](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L169-L174) |
| DS | model | new | 3 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@9](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L49-L54) |
| DS | mix | new | 3 | underdetermined | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [tests.js@9](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L49-L54) |
| DS | best | new | 2 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78), [readme.md@3](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/readme.md#L13-L18) |
| DS | drop | new | 3 | — | [tests.js@13](https://github.com/vercel/ms/blob/fe0bae301a6c41f68a01595658a4f4f0dcba0e84/tests.js#L73-L78) |
| DS | none | defer | 2 | — | — |
| DS | mismatch | defer | 2 | — | [readme.md@22](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/readme.md#L127-L132), [test.js@42](https://github.com/sindresorhus/pretty-ms/blob/540c8540d74e165a6674bbcf73695a98931a6fea/test.js#L247-L252) |

## bytes.js · confirmation · repair

[Old code](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/index.js) · [Changed code](https://github.com/visionmedia/bytes.js/blob/33cc74b5a79e41087a9c59a02d58bd3130539478/index.js) · [Later assertion](https://github.com/visionmedia/bytes.js/blob/33cc74b5a79e41087a9c59a02d58bd3130539478/test/byte-parse.js#L76) · 50 old checks per version

```text
bytes.js  bytes.parse('0x11')
old  17
new  0
```

Upstream labels the hexadecimal-looking byte string as a parsing fix. The selected radix remains a policy choice.

The type is an integer or null. The accepted radix of strings with no byte suffix is unspecified.

1. [Readme.md@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/Readme.md#L55-L59)

| Layer | Survivors | Minimum | First-minimum | Count |
| --- | --- | --- | --- | --- |
| tests | 2 | — | — | 0 |
| explicit | 2 | — | — | 0 |
| extended | 2 | — | — | 0 |

Additional yes/no question · the return value is strictly less than 8.5? Old / new · False / True

| Model | View | Answer | Votes | Route | Records |
| --- | --- | --- | --- | --- | --- |
| Q7 | lex | defer | 6 | underdetermined | [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59), [test/byte-parse.js@5](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L25-L30) |
| Q7 | model | defer | 6 | underdetermined | [test/byte-parse.js@13](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L73-L78), [Readme.md@2](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/Readme.md#L7-L12) |
| Q7 | mix | defer | 6 | underdetermined | [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59), [test/byte-parse.js@13](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L73-L78) |
| Q7 | best | old | 5 | — | [Readme.md@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/Readme.md#L55-L59) |
| Q7 | drop | defer | 5 | — | — |
| Q7 | none | defer | 5 | — | — |
| Q7 | mismatch | defer | 6 | — | [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60) |
| Q1 | lex | defer | 4 | underdetermined | [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59), [test/byte-parse.js@5](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L25-L30) |
| Q1 | model | defer | 4 | underdetermined | [test/byte-parse.js@3](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L13-L18), [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59) |
| Q1 | mix | defer | 4 | underdetermined | [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59), [test/byte-parse.js@3](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L13-L18) |
| Q1 | best | old | 5 | — | [Readme.md@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/Readme.md#L55-L59) |
| Q1 | drop | old | 5 | — | — |
| Q1 | none | old | 5 | — | — |
| Q1 | mismatch | defer | 4 | — | [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60) |
| DS | lex | old | 1 | underdetermined | [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59), [test/byte-parse.js@5](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L25-L30) |
| DS | model | defer | 4 | underdetermined | [test/byte-parse.js@4](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L19-L24), [test/byte-parse.js@9](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L49-L53) |
| DS | mix | defer | 4 | underdetermined | [test/byte-parse.js@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L55-L59), [test/byte-parse.js@4](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/test/byte-parse.js#L19-L24) |
| DS | best | defer | 2 | — | [Readme.md@10](https://github.com/visionmedia/bytes.js/blob/b18147964cf24296e57180212e0dacbf508f80e7/Readme.md#L55-L59) |
| DS | drop | defer | 2 | — | — |
| DS | none | defer | 2 | — | — |
| DS | mismatch | new | 2 | — | [test/basic.js@10](https://github.com/Qix-/color-convert/blob/7607099f70fb69925dbe24e3daf7ecc7b08c6d2b/test/basic.js#L55-L60) |
