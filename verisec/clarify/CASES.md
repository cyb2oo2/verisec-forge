# All selected historical calls

Call 0 is the common starting point. 1 is the added target and 2 is the holdout control. Only calls 3 onward may be purchased. The old and later cells are observed results. A dash indicates an unavailable observation. Follow the source links to see exact checks, including the unsupported truthiness case. A flag alone does not qualify a repair.

## human-format · main · uncertain

[Parent](https://github.com/JsCommunity/human-format/blob/45c0619aff4c390916f273b036d3d50c219a0963/index.js) · [Later](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.js) · [Commit](https://github.com/JsCommunity/human-format/commit/5ae7e7d7e058078c31cffefb6f8f999d9353aafb)

Parsing changes mention units and exponents. This exact call is stable.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["1 KI",{"scale":"binary"}]` | `1024` | `1024` | [old](https://github.com/JsCommunity/human-format/blob/45c0619aff4c390916f273b036d3d50c219a0963/index.spec.js#L211-L211) / [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L246-L246) |
| 1 | `["1 km",{"unit":"m"}]` | `1000` | `1000` | [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L223-L223) |
| 2 | `["-8.3M"]` | `-8300000` | `-8300000` | [old](https://github.com/JsCommunity/human-format/blob/45c0619aff4c390916f273b036d3d50c219a0963/index.spec.js#L199-L199) / [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L199-L199) |
| 3 | `["1e3"]` | `1000000000000000000` | `1000` | [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L205-L205) |
| 4 | `["1e3k"]` | `1000000000000000000` | `1000000` | [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L207-L207) |
| 5 | `["8.3M"]` | `8300000` | `8300000` | [old](https://github.com/JsCommunity/human-format/blob/45c0619aff4c390916f273b036d3d50c219a0963/index.spec.js#L198-L198) / [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L198-L198) |
| 6 | `["1g"]` | `1000000000` | `1000000000` | [old](https://github.com/JsCommunity/human-format/blob/45c0619aff4c390916f273b036d3d50c219a0963/index.spec.js#L209-L209) / [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L244-L244) |
| 7 | `["1 k",{"unit":"m"}]` | `1000` | `1000` | [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L226-L226) |
| 8 | `["100K"]` | `100000` | `100000` | [old](https://github.com/JsCommunity/human-format/blob/45c0619aff4c390916f273b036d3d50c219a0963/index.spec.js#L210-L210) / [assertion](https://github.com/JsCommunity/human-format/blob/5ae7e7d7e058078c31cffefb6f8f999d9353aafb/index.spec.js#L245-L245) |

Restricted proposals · asNumber / single / defaultOptions

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 10 | 0 | gain | 5 | 3 | hit |
| closed | 1 | 10 | 0 | Q7 | 7 | 3 | hit |
| closed | 1 | 10 | 0 | text | 7 | 3 | hit |
| closed | 1 | 10 | 0 | Q1 | 3 | 7 | hit |
| closed | 1 | 10 | 0 | DS | 7 | 5 | hit |
| closed | 2 | 10 | 1 | gain | 5 | 3 | hit |
| closed | 2 | 10 | 1 | Q7 | 5 | 3 | hit |
| closed | 2 | 10 | 1 | text | 5 | 8 | hit |
| closed | 2 | 10 | 1 | Q1 | 5 | 4 | hit |
| closed | 2 | 10 | 1 | DS | 5 | 6 | hit |
| old | 1 | 4 | 0 | gain | 5 | 3 | refuted |
| old | 1 | 4 | 0 | Q7 | 7 | 3 | refuted |
| old | 1 | 4 | 0 | text | 7 | 3 | refuted |
| old | 1 | 4 | 0 | Q1 | 7 | 8 | hit |
| old | 1 | 4 | 0 | DS | 6 | 7 | hit |
| old | 2 | 4 | 1 | gain | 5 | 3 | refuted |
| old | 2 | 4 | 1 | Q7 | 5 | 7 | hit |
| old | 2 | 4 | 1 | text | 5 | 8 | hit |
| old | 2 | 4 | 1 | Q1 | 5 | 3 | refuted |
| old | 2 | 4 | 1 | DS | 5 | 3 | refuted |

## javascript-number-formatter · confirmation · repair

[Parent](https://github.com/Mottie/javascript-number-formatter/blob/dbc37262e96e2ba9880238a4d3cb0c588f6e04c2/src/format.js) · [Later](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/src/format.js) · [Commit](https://github.com/Mottie/javascript-number-formatter/commit/d8c9359709b233e80d2ea85023c649354ae4cdfe)

Upstream identifies placeholder behavior as incorrect. The chosen value is stable.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["$ +#,###.00",1234567.89,{"enforceMaskSign":true}]` | `"$ +1,234,567.89"` | `"$ +1,234,567.89"` | [old](https://github.com/Mottie/javascript-number-formatter/blob/dbc37262e96e2ba9880238a4d3cb0c588f6e04c2/test/test.js#L120-L120) / [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L138-L138) |
| 1 | `["0.00",0.78]` | `"0.78"` | `"0.78"` | [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L76-L76) |
| 2 | `["###,####.00",123456789.98765433]` | `"1,2345,6789.99"` | `"1,2345,6789.99"` | [old](https://github.com/Mottie/javascript-number-formatter/blob/dbc37262e96e2ba9880238a4d3cb0c588f6e04c2/test/test.js#L49-L49) / [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L49-L49) |
| 3 | `["#.##0,",0]` | `"0"` | `"0"` | [old](https://github.com/Mottie/javascript-number-formatter/blob/dbc37262e96e2ba9880238a4d3cb0c588f6e04c2/test/test.js#L38-L38) / [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L38-L38) |
| 4 | `["00.00",0.78]` | `"00.78"` | `"00.78"` | [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L79-L79) |
| 5 | `["#,###.##",1234567]` | `"1,234,567.0"` | `"1,234,567"` | [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L69-L69) |
| 6 | `["#,##0.###0",1234567.89]` | `"1,234,567.8900"` | `"1,234,567.8900"` | [old](https://github.com/Mottie/javascript-number-formatter/blob/dbc37262e96e2ba9880238a4d3cb0c588f6e04c2/test/test.js#L61-L61) / [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L61-L61) |
| 7 | `["0.0000",0.78]` | `"0.7800"` | `"0.7800"` | [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L78-L78) |
| 8 | `["#.##0,",123456]` | `"123.456"` | `"123.456"` | [old](https://github.com/Mottie/javascript-number-formatter/blob/dbc37262e96e2ba9880238a4d3cb0c588f6e04c2/test/test.js#L37-L37) / [assertion](https://github.com/Mottie/javascript-number-formatter/blob/d8c9359709b233e80d2ea85023c649354ae4cdfe/test/test.js#L37-L37) |

Restricted proposals · defaultOptions / single / asNumber

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 4 | 1 | gain | 7 | 5 | hit |
| closed | 1 | 4 | 1 | Q7 | 4 | 7 | hit |
| closed | 1 | 4 | 1 | text | 7 | 4 | hit |
| closed | 1 | 4 | 1 | Q1 | 3 | 4 | hit |
| closed | 1 | 4 | 1 | DS | 3 | 4 | hit |
| closed | 2 | 4 | 0 | gain | 4 | 5 | hit |
| closed | 2 | 4 | 0 | Q7 | 6 | 7 | hit |
| closed | 2 | 4 | 0 | text | 6 | 7 | hit |
| closed | 2 | 4 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 4 | 0 | DS | 3 | 4 | hit |
| old | 1 | 2 | 1 | gain | 7 | 4 | hit |
| old | 1 | 2 | 1 | Q7 | 7 | 4 | hit |
| old | 1 | 2 | 1 | text | 7 | 4 | hit |
| old | 1 | 2 | 1 | Q1 | 3 | 4 | hit |
| old | 1 | 2 | 1 | DS | 3 | 4 | hit |
| old | 2 | 2 | 0 | gain | 4 | 6 | hit |
| old | 2 | 2 | 0 | Q7 | 6 | 7 | hit |
| old | 2 | 2 | 0 | text | 6 | 7 | hit |
| old | 2 | 2 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 2 | 0 | DS | 3 | 4 | hit |

## format-thousands · main · repair

[Parent](https://github.com/VovanR/format-thousands/blob/21ad6424a3fd8dc202ffcf9b31a75fefe3eded28/index.js) · [Later](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/index.js) · [Commit](https://github.com/VovanR/format-thousands/commit/3cac3ef662184c5f9971c211599048735d38ecc7)

Upstream explicitly corrects formatting of negative numbers.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[12]` | `"12"` | `"12"` | [old](https://github.com/VovanR/format-thousands/blob/21ad6424a3fd8dc202ffcf9b31a75fefe3eded28/test.js#L19-L19) / [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L19-L19) |
| 1 | `[-100000," "]` | `"- 100 000"` | `"-100 000"` | [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L71-L71) |
| 2 | `[1234567890,"_"]` | `"1_234_567_890"` | `"1_234_567_890"` | [old](https://github.com/VovanR/format-thousands/blob/21ad6424a3fd8dc202ffcf9b31a75fefe3eded28/test.js#L39-L39) / [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L39-L39) |
| 3 | `[-1000000000.545," "]` | `"-10 000 000 00. 545"` | `"-1 000 000 000.545"` | [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L66-L66) |
| 4 | `[123456.1234567," "]` | `"12 345 6.1 234 567"` | `"123 456.1234567"` | [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L67-L67) |
| 5 | `[1234567890,{"separator":"_"}]` | `"1_234_567_890"` | `"1_234_567_890"` | [old](https://github.com/VovanR/format-thousands/blob/21ad6424a3fd8dc202ffcf9b31a75fefe3eded28/test.js#L40-L40) / [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L40-L40) |
| 6 | `[0]` | `"0"` | `"0"` | [old](https://github.com/VovanR/format-thousands/blob/21ad6424a3fd8dc202ffcf9b31a75fefe3eded28/test.js#L15-L15) / [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L15-L15) |
| 7 | `[10000.0001," "]` | `"1 000 0.0 001"` | `"10 000.0001"` | [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L65-L65) |
| 8 | `[123]` | `"123"` | `"123"` | [old](https://github.com/VovanR/format-thousands/blob/21ad6424a3fd8dc202ffcf9b31a75fefe3eded28/test.js#L23-L23) / [assertion](https://github.com/VovanR/format-thousands/blob/3cac3ef662184c5f9971c211599048735d38ecc7/test.js#L23-L23) |

Restricted proposals · single / defaultOptions / asNumber

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 14 | None | gain | 3 | 7 | ambiguous |
| closed | 1 | 14 | None | Q7 | 3 | 4 | ambiguous |
| closed | 1 | 14 | None | text | 3 | 4 | ambiguous |
| closed | 1 | 14 | None | Q1 | 3 | 7 | ambiguous |
| closed | 1 | 14 | None | DS | 3 | 4 | ambiguous |
| closed | 2 | 11 | 1 | gain | 3 | 5 | hit |
| closed | 2 | 11 | 1 | Q7 | 5 | 3 | hit |
| closed | 2 | 11 | 1 | text | 5 | 3 | hit |
| closed | 2 | 11 | 1 | Q1 | 8 | 3 | hit |
| closed | 2 | 11 | 1 | DS | 5 | 3 | hit |
| old | 1 | 5 | None | gain | 3 | 7 | refuted |
| old | 1 | 5 | None | Q7 | 3 | 4 | refuted |
| old | 1 | 5 | None | text | 3 | 4 | refuted |
| old | 1 | 5 | None | Q1 | 3 | 7 | refuted |
| old | 1 | 5 | None | DS | 3 | 6 | refuted |
| old | 2 | 5 | 1 | gain | 3 | 5 | refuted |
| old | 2 | 5 | 1 | Q7 | 5 | 3 | refuted |
| old | 2 | 5 | 1 | text | 5 | 3 | refuted |
| old | 2 | 5 | 1 | Q1 | 5 | 7 | refuted |
| old | 2 | 5 | 1 | DS | 3 | 6 | refuted |

## string-similarity · confirmation · uncertain

[Parent](https://github.com/aceakash/string-similarity/blob/ff6b7e78941b79e796807012c1a6ae0ff18f9f78/compare-strings.js) · [Later](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.js) · [Commit](https://github.com/aceakash/string-similarity/commit/97fb4c74ef43671cf5898eb62855785739ad3c06)

Additional tests of identity and letter case. No established failure here.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["french","quebec"]` | `0` | `0` | [old](https://github.com/aceakash/string-similarity/blob/ff6b7e78941b79e796807012c1a6ae0ff18f9f78/compare-strings.spec.js#L13-L13) / [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L9-L9) |
| 1 | `["france","france"]` | `1` | `1` | [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L13-L13) |
| 2 | `["this will have a typo somewhere","this will huve a typo somewhere"]` | `0.9` | `0.9` | [old](https://github.com/aceakash/string-similarity/blob/ff6b7e78941b79e796807012c1a6ae0ff18f9f78/compare-strings.spec.js#L21-L21) / [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L29-L29) |
| 3 | `["this has one extra word","this has one word"]` | `0.8333333333333334` | `0.8333333333333334` | [old](https://github.com/aceakash/string-similarity/blob/ff6b7e78941b79e796807012c1a6ae0ff18f9f78/compare-strings.spec.js#L25-L25) / [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L33-L33) |
| 4 | `["fRaNce","france"]` | `1` | `1` | [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L17-L17) |
| 5 | `["web applications","applications of the web"]` | `0.896551724137931` | `0.896551724137931` | [old](https://github.com/aceakash/string-similarity/blob/ff6b7e78941b79e796807012c1a6ae0ff18f9f78/compare-strings.spec.js#L17-L17) / [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L25-L25) |
| 6 | `["healed","sealed"]` | `0.8` | `0.8` | [old](https://github.com/aceakash/string-similarity/blob/ff6b7e78941b79e796807012c1a6ae0ff18f9f78/compare-strings.spec.js#L9-L9) / [assertion](https://github.com/aceakash/string-similarity/blob/97fb4c74ef43671cf5898eb62855785739ad3c06/compare-strings.spec.js#L21-L21) |

Restricted proposals · words / lower / trim

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 1 | 0 | gain | 4 | 6 | hit |
| closed | 1 | 1 | 0 | Q7 | 4 | 3 | hit |
| closed | 1 | 1 | 0 | text | 4 | 6 | hit |
| closed | 1 | 1 | 0 | Q1 | 4 | 3 | hit |
| closed | 1 | 1 | 0 | DS | 3 | 4 | hit |
| closed | 2 | 1 | 0 | gain | 3 | 5 | hit |
| closed | 2 | 1 | 0 | Q7 | 3 | 4 | hit |
| closed | 2 | 1 | 0 | text | 4 | 3 | hit |
| closed | 2 | 1 | 0 | Q1 | 4 | 3 | hit |
| closed | 2 | 1 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | 0 | gain | 4 | 6 | hit |
| old | 1 | 1 | 0 | Q7 | 4 | 3 | hit |
| old | 1 | 1 | 0 | text | 4 | 6 | hit |
| old | 1 | 1 | 0 | Q1 | 4 | 3 | hit |
| old | 1 | 1 | 0 | DS | 3 | 4 | hit |
| old | 2 | 1 | 0 | gain | 3 | 5 | hit |
| old | 2 | 1 | 0 | Q7 | 3 | 4 | hit |
| old | 2 | 1 | 0 | text | 4 | 3 | hit |
| old | 2 | 1 | 0 | Q1 | 4 | 3 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## just · main · uncertain

[Parent](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/packages/string-kebab-case/index.js) · [Later](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/packages/string-kebab-case/index.js) · [Commit](https://github.com/angus-c/just/commit/8dedcd1f19a0257e5c6b9a767838d275b30c663d)

Removal of terminal hyphens can be a normalization policy change.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["MapGL-_-beta"]` | `"map-gl-beta"` | `"map-gl-beta"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L34-L34) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L41-L41) |
| 1 | `["Rank (Ordinal)"]` | `"rank-ordinal-"` | `"rank-ordinal"` | [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L30-L30) |
| 2 | `["the*quick-brown_fox"]` | `"the-quick-brown-fox"` | `"the-quick-brown-fox"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L15-L15) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L15-L15) |
| 3 | `["the** **quick-_-brown_:fox"]` | `"the-quick-brown-fox"` | `"the-quick-brown-fox"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L23-L23) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L23-L23) |
| 4 | `["the quick     brownfox"]` | `"the-quick-brownfox"` | `"the-quick-brownfox"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L7-L7) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L7-L7) |
| 5 | `["theQuickBrownFox"]` | `"the-quick-brown-fox"` | `"the-quick-brown-fox"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L29-L29) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L36-L36) |
| 6 | `["MapGL-_-Beta"]` | `"map-gl-beta"` | `"map-gl-beta"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L33-L33) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L40-L40) |
| 7 | `["*Rank Ordinal*"]` | `"-rank-ordinal-"` | `"rank-ordinal"` | [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L29-L29) |
| 8 | `["the QuickBrown Fox"]` | `"the-quick-brown-fox"` | `"the-quick-brown-fox"` | [old](https://github.com/angus-c/just/blob/cefd53bba3d857b3e99b76cbc3d92683eb7027e2/test/string-kebab-case/index.js#L30-L30) / [assertion](https://github.com/angus-c/just/blob/8dedcd1f19a0257e5c6b9a767838d275b30c663d/test/string-kebab-case/index.js#L37-L37) |

Restricted proposals · words / trim / lower

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 1 | gain | 7 | 4 | hit |
| closed | 1 | 2 | 1 | Q7 | 7 | 3 | hit |
| closed | 1 | 2 | 1 | text | 7 | 8 | hit |
| closed | 1 | 2 | 1 | Q1 | 7 | 3 | hit |
| closed | 1 | 2 | 1 | DS | 6 | 3 | ambiguous |
| closed | 2 | 2 | 0 | gain | 7 | 3 | hit |
| closed | 2 | 2 | 0 | Q7 | 3 | 8 | hit |
| closed | 2 | 2 | 0 | text | 3 | 8 | hit |
| closed | 2 | 2 | 0 | Q1 | 8 | 7 | hit |
| closed | 2 | 2 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 7 | 4 | refuted |
| old | 1 | 1 | None | Q7 | 7 | 5 | refuted |
| old | 1 | 1 | None | text | 7 | 8 | refuted |
| old | 1 | 1 | None | Q1 | 7 | 6 | refuted |
| old | 1 | 1 | None | DS | 6 | 4 | wrong |
| old | 2 | 1 | 0 | gain | 3 | 8 | hit |
| old | 2 | 1 | 0 | Q7 | 3 | 4 | hit |
| old | 2 | 1 | 0 | text | 3 | 8 | hit |
| old | 2 | 1 | 0 | Q1 | 3 | 8 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## filesize.js · main · repair

[Parent](https://github.com/avoidwork/filesize.js/blob/77902c8c76adecc2e9db3a9125e9edc744377f1a/src/filesize.js) · [Later](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/src/filesize.js) · [Commit](https://github.com/avoidwork/filesize.js/commit/843222d86979864d9a37b6a5cb69e52a75d73271)

An existing forced exponent must still be honored at zero.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[1234,{"locale":"de-DE","precision":2}]` | `"1,2 kB"` | `"1,2 kB"` | [old](https://github.com/avoidwork/filesize.js/blob/77902c8c76adecc2e9db3a9125e9edc744377f1a/tests/unit/filesize.test.js#L441-L441) / [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L464-L464) |
| 1 | `[0,{"exponent":2}]` | `"0 B"` | `"0 MB"` | [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L90-L90) |
| 2 | `["1.024e3"]` | `"1.02 kB"` | `"1.02 kB"` | [old](https://github.com/avoidwork/filesize.js/blob/77902c8c76adecc2e9db3a9125e9edc744377f1a/tests/unit/filesize.test.js#L1228-L1228) / [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L1251-L1251) |
| 3 | `[1000,{"pad":true,"round":2}]` | `"1.00 kB"` | `"1.00 kB"` | [old](https://github.com/avoidwork/filesize.js/blob/77902c8c76adecc2e9db3a9125e9edc744377f1a/tests/unit/filesize.test.js#L240-L240) / [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L263-L263) |
| 4 | `[0,{"pad":true,"round":2}]` | `"0.00 B"` | `"0.00 B"` | [old](https://github.com/avoidwork/filesize.js/blob/77902c8c76adecc2e9db3a9125e9edc744377f1a/tests/unit/filesize.test.js#L90-L90) / [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L113-L113) |
| 5 | `[1500000,{"fullform":true,"locale":"de-DE"}]` | `"1,5 megabytes"` | `"1,5 megabytes"` | [old](https://github.com/avoidwork/filesize.js/blob/77902c8c76adecc2e9db3a9125e9edc744377f1a/tests/unit/filesize.test.js#L412-L412) / [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L435-L435) |
| 6 | `[0,{"exponent":0}]` | `"0 B"` | `"0 B"` | [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L98-L98) |
| 7 | `[0,{"exponent":2,"fullform":true}]` | `"0 bytes"` | `"0 megabytes"` | [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L95-L95) |
| 8 | `[0,{"exponent":2,"output":"exponent"}]` | `0` | `2` | [assertion](https://github.com/avoidwork/filesize.js/blob/843222d86979864d9a37b6a5cb69e52a75d73271/tests/unit/filesize.test.js#L103-L103) |

Restricted proposals · single / asNumber / noPrecision

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 1 | gain | 7 | 6 | hit |
| closed | 1 | 2 | 1 | Q7 | 8 | 7 | hit |
| closed | 1 | 2 | 1 | text | 6 | 8 | hit |
| closed | 1 | 2 | 1 | Q1 | 8 | 3 | hit |
| closed | 1 | 2 | 1 | DS | 3 | 4 | ambiguous |
| closed | 2 | 4 | None | gain | 7 | 3 | ambiguous |
| closed | 2 | 4 | None | Q7 | 3 | 4 | ambiguous |
| closed | 2 | 4 | None | text | 3 | 4 | ambiguous |
| closed | 2 | 4 | None | Q1 | 8 | 3 | ambiguous |
| closed | 2 | 4 | None | DS | 3 | 4 | ambiguous |
| old | 1 | 1 | None | gain | 6 | 7 | refuted |
| old | 1 | 1 | None | Q7 | 8 | 6 | refuted |
| old | 1 | 1 | None | text | 6 | 8 | refuted |
| old | 1 | 1 | None | Q1 | 8 | 7 | refuted |
| old | 1 | 1 | None | DS | 3 | 4 | wrong |
| old | 2 | 2 | None | gain | 3 | 5 | ambiguous |
| old | 2 | 2 | None | Q7 | 3 | 4 | ambiguous |
| old | 2 | 2 | None | text | 3 | 4 | ambiguous |
| old | 2 | 2 | None | Q1 | 8 | 7 | refuted |
| old | 2 | 2 | None | DS | 3 | 4 | ambiguous |

## short-number · main · repair

[Parent](https://github.com/cfj/short-number/blob/1ec555b0c0762a3d75e2ad3bf68c7677c26e426e/index.js) · [Later](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/index.js) · [Commit](https://github.com/cfj/short-number/commit/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408) · [Related issue](https://github.com/cfj/short-number/issues/5)

Linked issue 5 names the precise one-million boundary.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[-344843000000]` | `"-344.8B"` | `"-344.8B"` | [old](https://github.com/cfj/short-number/blob/1ec555b0c0762a3d75e2ad3bf68c7677c26e426e/test.js#L33-L33) / [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L38-L38) |
| 1 | `[1000000]` | `"1000K"` | `"1M"` | [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L12-L12) |
| 2 | `[344843000000]` | `"344.8B"` | `"344.8B"` | [old](https://github.com/cfj/short-number/blob/1ec555b0c0762a3d75e2ad3bf68c7677c26e426e/test.js#L17-L17) / [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L19-L19) |
| 3 | `[-49653234]` | `"-49.7M"` | `"-49.7M"` | [old](https://github.com/cfj/short-number/blob/1ec555b0c0762a3d75e2ad3bf68c7677c26e426e/test.js#L29-L29) / [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L33-L33) |
| 4 | `[-984938293]` | `"-984.9M"` | `"-984.9M"` | [old](https://github.com/cfj/short-number/blob/1ec555b0c0762a3d75e2ad3bf68c7677c26e426e/test.js#L30-L30) / [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L34-L34) |
| 5 | `[-64743000000]` | `"-64.7B"` | `"-64.7B"` | [old](https://github.com/cfj/short-number/blob/1ec555b0c0762a3d75e2ad3bf68c7677c26e426e/test.js#L32-L32) / [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L37-L37) |
| 6 | `[1000000000]` | `"1000M"` | `"1B"` | [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L16-L16) |
| 7 | `[-1000000]` | `"-1000K"` | `"-1M"` | [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L31-L31) |
| 8 | `[-1000000000]` | `"-1000M"` | `"-1B"` | [assertion](https://github.com/cfj/short-number/blob/4aacd7a8e4f215473ae5e9bdebe5c6eb6a789408/test.js#L35-L35) |

Restricted proposals · asNumber / single / unsigned

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 4 | 1 | gain | 6 | 7 | hit |
| closed | 1 | 4 | 1 | Q7 | 7 | 5 | ambiguous |
| closed | 1 | 4 | 1 | text | 7 | 5 | ambiguous |
| closed | 1 | 4 | 1 | Q1 | 3 | 6 | hit |
| closed | 1 | 4 | 1 | DS | 3 | 4 | ambiguous |
| closed | 2 | 4 | 0 | gain | 6 | 7 | hit |
| closed | 2 | 4 | 0 | Q7 | 5 | 6 | hit |
| closed | 2 | 4 | 0 | text | 5 | 6 | hit |
| closed | 2 | 4 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 4 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 6 | 7 | refuted |
| old | 1 | 1 | None | Q7 | 7 | 5 | refuted |
| old | 1 | 1 | None | text | 7 | 5 | refuted |
| old | 1 | 1 | None | Q1 | 3 | 4 | wrong |
| old | 1 | 1 | None | DS | 3 | 4 | wrong |
| old | 2 | 1 | 0 | gain | 6 | 5 | refuted |
| old | 2 | 1 | 0 | Q7 | 5 | 6 | refuted |
| old | 2 | 1 | 0 | text | 5 | 6 | refuted |
| old | 2 | 1 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## pretty-number · confirmation · uncertain

[Parent](https://github.com/dfcreative/pretty-number/blob/9a8f2c554e0b7b0b8988db06ad67e1f32e6289e3/index.js) · [Later](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/index.js) · [Commit](https://github.com/dfcreative/pretty-number/commit/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581)

Generic fix title does not distinguish a new precision policy from an old requirement.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[0.0072973525664,3]` | `"7.297 352 5664 × 10⁻³"` | `"7.297 352 5664 × 10⁻³"` | [old](https://github.com/dfcreative/pretty-number/blob/9a8f2c554e0b7b0b8988db06ad67e1f32e6289e3/test.js#L4-L4) / [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L8-L8) |
| 1 | `[77.4241787278999]` | `"77.424 178 727 8999"` | `"77.424 178 7279"` | [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L6-L6) |
| 2 | `[1]` | `"1"` | `"1"` | [old](https://github.com/dfcreative/pretty-number/blob/9a8f2c554e0b7b0b8988db06ad67e1f32e6289e3/test.js#L10-L10) / [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L14-L14) |
| 3 | `[-0.005]` | `"−0"` | `"−0.005"` | [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L4-L4) |
| 4 | `[-0.0005]` | `"−0"` | `"−0.0005"` | [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L5-L5) |
| 5 | `[0]` | `"0"` | `"0"` | [old](https://github.com/dfcreative/pretty-number/blob/9a8f2c554e0b7b0b8988db06ad67e1f32e6289e3/test.js#L11-L11) / [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L15-L15) |
| 6 | `[72973525.664]` | `"72 973 525.664"` | `"72 973 525.664"` | [old](https://github.com/dfcreative/pretty-number/blob/9a8f2c554e0b7b0b8988db06ad67e1f32e6289e3/test.js#L16-L16) / [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L20-L20) |
| 7 | `[10]` | `"10¹"` | `"10"` | [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L7-L7) |
| 8 | `[9999]` | `"9 999"` | `"9 999"` | [old](https://github.com/dfcreative/pretty-number/blob/9a8f2c554e0b7b0b8988db06ad67e1f32e6289e3/test.js#L5-L5) / [assertion](https://github.com/dfcreative/pretty-number/blob/ffb8ff4f0f8de85671643c17a8e10fd1dcc45581/test.js#L9-L9) |

Restricted proposals · noPrecision / asNumber / single

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 10 | 2 | gain | 4 | 7 | hit |
| closed | 1 | 10 | 2 | Q7 | 6 | 3 | ambiguous |
| closed | 1 | 10 | 2 | text | 6 | 3 | ambiguous |
| closed | 1 | 10 | 2 | Q1 | 3 | 4 | ambiguous |
| closed | 1 | 10 | 2 | DS | 3 | 4 | ambiguous |
| closed | 2 | 8 | 0 | gain | 4 | 7 | hit |
| closed | 2 | 8 | 0 | Q7 | 3 | 4 | hit |
| closed | 2 | 8 | 0 | text | 5 | 3 | hit |
| closed | 2 | 8 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 8 | 0 | DS | 3 | 4 | hit |
| old | 1 | 3 | None | gain | 4 | 6 | refuted |
| old | 1 | 3 | None | Q7 | 6 | 3 | refuted |
| old | 1 | 3 | None | text | 6 | 3 | refuted |
| old | 1 | 3 | None | Q1 | 3 | 4 | refuted |
| old | 1 | 3 | None | DS | 3 | 5 | refuted |
| old | 2 | 3 | 0 | gain | 5 | 4 | refuted |
| old | 2 | 3 | 0 | Q7 | 3 | 4 | refuted |
| old | 2 | 3 | 0 | text | 5 | 3 | refuted |
| old | 2 | 3 | 0 | Q1 | 3 | 4 | refuted |
| old | 2 | 3 | 0 | DS | 3 | 8 | refuted |

## runes · confirmation · uncertain

[Parent](https://github.com/dotcypress/runes/blob/c28680deb2a12e9547df3236e0009bd41f25b563/index.js) · [Later](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/index.js) · [Commit](https://github.com/dotcypress/runes/commit/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14) · [Related issue](https://github.com/dotcypress/runes/issues/2)

The change extends grapheme support. Issue 2 names Tamil, whereas the locked case is Thai.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["🎅🏻🎅🏼🎅🏽🎅🏾🎅🏿"]` | `["🎅🏻","🎅🏼","🎅🏽","🎅🏾","🎅🏿"]` | `["🎅🏻","🎅🏼","🎅🏽","🎅🏾","🎅🏿"]` | [old](https://github.com/dotcypress/runes/blob/c28680deb2a12e9547df3236e0009bd41f25b563/test/runes.js#L90-L90) / [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L90-L90) |
| 1 | `["ม้าลายหกตั"]` | `["ม","้","า","ล","า","ย","ห","ก","ต","ั"]` | `["ม้","า","ล","า","ย","ห","ก","ตั"]` | [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L105-L105) |
| 2 | `["🍕abd"]` | `["🍕","a","b","d"]` | `["🍕","a","b","d"]` | [old](https://github.com/dotcypress/runes/blob/c28680deb2a12e9547df3236e0009bd41f25b563/test/runes.js#L13-L13) / [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L13-L13) |
| 3 | `["🏳️‍🌈"]` | `["🏳️‍🌈"]` | `["🏳️‍🌈"]` | [old](https://github.com/dotcypress/runes/blob/c28680deb2a12e9547df3236e0009bd41f25b563/test/runes.js#L98-L98) / [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L98-L98) |
| 4 | `["Hello"]` | `["H","e","l","l","o"]` | `["H","e","l","l","o"]` | [old](https://github.com/dotcypress/runes/blob/c28680deb2a12e9547df3236e0009bd41f25b563/test/runes.js#L51-L51) / [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L51-L51) |
| 5 | `["a"]` | `["a"]` | `["a"]` | [old](https://github.com/dotcypress/runes/blob/c28680deb2a12e9547df3236e0009bd41f25b563/test/runes.js#L47-L47) / [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L47-L47) |
| 6 | `["நகரத்தில்"]` | `["ந","க","ர","த","்","த","ி","ல","்"]` | `["ந","க","ர","த்","தி","ல்"]` | [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L104-L104) |
| 7 | `[" ำ"]` | `[" ","ำ"]` | `[" ำ"]` | [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L103-L103) |
| 8 | `["g̈"]` | `["g","̈"]` | `["g̈"]` | [assertion](https://github.com/dotcypress/runes/blob/17753ea5f0a3d2d3ecd60c329cc85b82f223ef14/test/runes.js#L102-L102) |

Restricted proposals · defaultOptions / single / words

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 10 | 1 | gain | 6 | 7 | hit |
| closed | 1 | 10 | 1 | Q7 | 6 | 3 | hit |
| closed | 1 | 10 | 1 | text | 6 | 3 | hit |
| closed | 1 | 10 | 1 | Q1 | 3 | 4 | ambiguous |
| closed | 1 | 10 | 1 | DS | 3 | 4 | ambiguous |
| closed | 2 | 10 | 0 | gain | 7 | 6 | hit |
| closed | 2 | 10 | 0 | Q7 | 3 | 6 | hit |
| closed | 2 | 10 | 0 | text | 3 | 6 | hit |
| closed | 2 | 10 | 0 | Q1 | 8 | 7 | hit |
| closed | 2 | 10 | 0 | DS | 3 | 4 | hit |
| old | 1 | 3 | None | gain | 4 | 7 | refuted |
| old | 1 | 3 | None | Q7 | 6 | 3 | refuted |
| old | 1 | 3 | None | text | 6 | 3 | refuted |
| old | 1 | 3 | None | Q1 | 3 | 4 | wrong |
| old | 1 | 3 | None | DS | 3 | 4 | wrong |
| old | 2 | 3 | 0 | gain | 4 | 7 | refuted |
| old | 2 | 3 | 0 | Q7 | 3 | 6 | refuted |
| old | 2 | 3 | 0 | text | 3 | 6 | refuted |
| old | 2 | 3 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 3 | 0 | DS | 3 | 4 | hit |

## zero-fill · confirmation · feature

[Parent](https://github.com/feross/zero-fill/blob/4a33580df8787f456cf509a58b3d33f5cb563aa8/index.js) · [Later](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/index.js) · [Commit](https://github.com/feross/zero-fill/commit/31a98ca13d3c78517d94e62968aa8c19a82e6fb8)

Introduces a custom padding character.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[4,1]` | `"0001"` | `"0001"` | [old](https://github.com/feross/zero-fill/blob/4a33580df8787f456cf509a58b3d33f5cb563aa8/test/basic.js#L5-L5) / [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L5-L5) |
| 1 | `[10,1,"x"]` | `"0000000001"` | `"xxxxxxxxx1"` | [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L30-L30) |
| 2 | `[10,1]` | `"0000000001"` | `"0000000001"` | [old](https://github.com/feross/zero-fill/blob/4a33580df8787f456cf509a58b3d33f5cb563aa8/test/basic.js#L6-L6) / [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L6-L6) |
| 3 | `[10,55,"x"]` | `"0000000055"` | `"xxxxxxxx55"` | [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L31-L31) |
| 4 | `[1,1,"x"]` | `"1"` | `"1"` | [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L32-L32) |
| 5 | `[0,1]` | `"1"` | `"1"` | [old](https://github.com/feross/zero-fill/blob/4a33580df8787f456cf509a58b3d33f5cb563aa8/test/basic.js#L14-L14) / [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L15-L15) |
| 6 | `[1,1]` | `"1"` | `"1"` | [old](https://github.com/feross/zero-fill/blob/4a33580df8787f456cf509a58b3d33f5cb563aa8/test/basic.js#L7-L7) / [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L8-L8) |
| 7 | `[10,55]` | `"0000000055"` | `"0000000055"` | [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L7-L7) |
| 8 | `[1,20]` | `"20"` | `"20"` | [old](https://github.com/feross/zero-fill/blob/4a33580df8787f456cf509a58b3d33f5cb563aa8/test/basic.js#L12-L12) / [assertion](https://github.com/feross/zero-fill/blob/31a98ca13d3c78517d94e62968aa8c19a82e6fb8/test/basic.js#L13-L13) |

Restricted proposals · single / noPrecision / unsigned

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 1 | gain | 3 | 4 | hit |
| closed | 1 | 2 | 1 | Q7 | 3 | 4 | hit |
| closed | 1 | 2 | 1 | text | 3 | 4 | hit |
| closed | 1 | 2 | 1 | Q1 | 3 | 4 | hit |
| closed | 1 | 2 | 1 | DS | 3 | 4 | hit |
| closed | 2 | 2 | 0 | gain | 3 | 6 | hit |
| closed | 2 | 2 | 0 | Q7 | 3 | 4 | hit |
| closed | 2 | 2 | 0 | text | 7 | 6 | hit |
| closed | 2 | 2 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 2 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 4 | 3 | refuted |
| old | 1 | 1 | None | Q7 | 3 | 4 | refuted |
| old | 1 | 1 | None | text | 3 | 4 | refuted |
| old | 1 | 1 | None | Q1 | 3 | 4 | refuted |
| old | 1 | 1 | None | DS | 3 | 4 | refuted |
| old | 2 | 1 | 0 | gain | 6 | 7 | hit |
| old | 2 | 1 | 0 | Q7 | 3 | 4 | refuted |
| old | 2 | 1 | 0 | text | 7 | 6 | hit |
| old | 2 | 1 | 0 | Q1 | 3 | 7 | refuted |
| old | 2 | 1 | 0 | DS | 3 | 4 | refuted |

## is-iterable · confirmation · uncertain

[Parent](https://github.com/hemanth/is-iterable/blob/af3cb8a4051fe5090732b0534dde3c93e3600300/index.js) · [Later](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/index.js) · [Commit](https://github.com/hemanth/is-iterable/commit/ffac5b068e2481bd6ea675b10d417856949dc452)

Scope of the previous interface for primitive strings is not clear from the change.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[1]` | `false` | `false` | [old](https://github.com/hemanth/is-iterable/blob/af3cb8a4051fe5090732b0534dde3c93e3600300/test.js#L12-L12) / [assertion](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/test.js#L12-L12) |
| 1 | `["foo"]` | `false` | `true` | [assertion](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/test.js#L32-L32) |
| 2 | `[{}]` | `false` | `false` | [old](https://github.com/hemanth/is-iterable/blob/af3cb8a4051fe5090732b0534dde3c93e3600300/test.js#L6-L6) / [assertion](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/test.js#L6-L6) |
| 3 | `[true]` | `false` | `false` | [old](https://github.com/hemanth/is-iterable/blob/af3cb8a4051fe5090732b0534dde3c93e3600300/test.js#L9-L9) / [assertion](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/test.js#L9-L9) |
| 4 | `[[1,2,3]]` | `true` | `true` | [old](https://github.com/hemanth/is-iterable/blob/af3cb8a4051fe5090732b0534dde3c93e3600300/test.js#L33-L33) / [assertion](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/test.js#L34-L34) |
| 5 | `[null]` | `false` | `false` | [old](https://github.com/hemanth/is-iterable/blob/af3cb8a4051fe5090732b0534dde3c93e3600300/test.js#L23-L23) / [assertion](https://github.com/hemanth/is-iterable/blob/ffac5b068e2481bd6ea675b10d417856949dc452/test.js#L23-L23) |

Restricted proposals · single / defaultOptions / words

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | None | gain | 4 | 3 | ambiguous |
| closed | 1 | 2 | None | Q7 | 3 | 5 | ambiguous |
| closed | 1 | 2 | None | text | 3 | 5 | ambiguous |
| closed | 1 | 2 | None | Q1 | 3 | 4 | ambiguous |
| closed | 1 | 2 | None | DS | 4 | 3 | ambiguous |
| closed | 2 | 1 | 0 | gain | 4 | 3 | hit |
| closed | 2 | 1 | 0 | Q7 | 3 | 4 | hit |
| closed | 2 | 1 | 0 | text | 3 | 5 | hit |
| closed | 2 | 1 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 1 | 0 | DS | 5 | 3 | hit |
| old | 1 | 1 | None | gain | 4 | 3 | wrong |
| old | 1 | 1 | None | Q7 | 3 | 4 | wrong |
| old | 1 | 1 | None | text | 3 | 5 | wrong |
| old | 1 | 1 | None | Q1 | 3 | 4 | wrong |
| old | 1 | 1 | None | DS | 4 | 3 | wrong |
| old | 2 | 1 | 0 | gain | 4 | 3 | hit |
| old | 2 | 1 | 0 | Q7 | 3 | 4 | hit |
| old | 2 | 1 | 0 | text | 3 | 5 | hit |
| old | 2 | 1 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## shallow-equals · main · repair

[Parent](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/index.js) · [Later](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/index.js) · [Commit](https://github.com/hughsk/shallow-equals/commit/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d)

The change specifically rejects equating a null operand with an object.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[{"a":"a","b":"b","c":"c"},{"a":"a","b":"b","c":"c"}]` | `true` | `true` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L43-L46) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L43-L46) |
| 1 | `[{},null]` | `true` | `false` | [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L56-L59) |
| 2 | `[[1,2,3,4,5],[1,2,3,4,5]]` | `true` | `true` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L5-L8) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L5-L8) |
| 3 | `[{"a":"a","b":"b","c":"c","d":"d"},{"a":"a","b":"b","c":"c"}]` | `false` | `false` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L61-L64) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L66-L69) |
| 4 | `[null,null]` | `true` | `true` | [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L85-L85) |
| 5 | `[["a","b","c"],"abc"]` | `false` | `false` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L34-L37) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L34-L37) |
| 6 | `["hello","hello"]` | `true` | `true` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L80-L80) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L86-L86) |
| 7 | `[[1,2,3,4,5],[1,2,3,4,5,6]]` | `false` | `false` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L23-L26) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L23-L26) |
| 8 | `[[1,2,3,4,5],[5,4,3,2,1]]` | `false` | `false` | [old](https://github.com/hughsk/shallow-equals/blob/ec23b8956243131114ecc4b5457f4fed2c347c01/test.js#L18-L21) / [assertion](https://github.com/hughsk/shallow-equals/blob/6fa5f6be9787a2e73ee59ceb7de63b78fb545f5d/test.js#L18-L21) |

Restricted proposals · defaultOptions / single / reverse

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | None | gain | 3 | 4 | ambiguous |
| closed | 1 | 2 | None | Q7 | 4 | 3 | ambiguous |
| closed | 1 | 2 | None | text | 4 | 3 | ambiguous |
| closed | 1 | 2 | None | Q1 | 4 | 3 | ambiguous |
| closed | 1 | 2 | None | DS | 3 | 4 | ambiguous |
| closed | 2 | 1 | 0 | gain | 7 | 8 | hit |
| closed | 2 | 1 | 0 | Q7 | 7 | 3 | hit |
| closed | 2 | 1 | 0 | text | 7 | 8 | hit |
| closed | 2 | 1 | 0 | Q1 | 8 | 3 | hit |
| closed | 2 | 1 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 3 | 4 | wrong |
| old | 1 | 1 | None | Q7 | 4 | 3 | wrong |
| old | 1 | 1 | None | text | 4 | 3 | wrong |
| old | 1 | 1 | None | Q1 | 4 | 3 | wrong |
| old | 1 | 1 | None | DS | 3 | 4 | wrong |
| old | 2 | 1 | 0 | gain | 7 | 8 | hit |
| old | 2 | 1 | 0 | Q7 | 7 | 3 | hit |
| old | 2 | 1 | 0 | text | 7 | 8 | hit |
| old | 2 | 1 | 0 | Q1 | 8 | 3 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## is-empty · main · repair

[Parent](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/lib/index.js) · [Later](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/lib/index.js) · [Commit](https://github.com/ianstormtaylor/is-empty/commit/bc757a0b09ab6f84f055a51e36c941fb76c9f63a) · [Related issue](https://github.com/ianstormtaylor/is-empty/issues/8)

Linked issue 8 identifies the nonempty literal Error being classified as empty.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[""]` | `true` | `true` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L18-L18) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L18-L18) |
| 1 | `["Error"]` | `true` | `false` | [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L20-L20) |
| 2 | `["string"]` | `false` | `false` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L19-L19) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L19-L19) |
| 3 | `[[]]` | `true` | `true` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L7-L7) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L7-L7) |
| 4 | `[null]` | `true` | `true` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L33-L33) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L34-L34) |
| 5 | `[42]` | `false` | `false` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L24-L24) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L25-L25) |
| 6 | `[true]` | `false` | `false` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L39-L39) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L41-L41) |
| 7 | `[false]` | `false` | `false` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L38-L38) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L40-L40) |
| 8 | `[{"a":"b"}]` | `false` | `false` | [old](https://github.com/ianstormtaylor/is-empty/blob/58ce31645484c8b409625e36209da28a8f95e666/test/index.js#L13-L13) / [assertion](https://github.com/ianstormtaylor/is-empty/blob/bc757a0b09ab6f84f055a51e36c941fb76c9f63a/test/index.js#L13-L13) |

Restricted proposals · trim / single / defaultOptions

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | None | gain | 6 | 5 | ambiguous |
| closed | 1 | 2 | None | Q7 | 6 | 7 | ambiguous |
| closed | 1 | 2 | None | text | 6 | 7 | ambiguous |
| closed | 1 | 2 | None | Q1 | 3 | 6 | ambiguous |
| closed | 1 | 2 | None | DS | 8 | 3 | ambiguous |
| closed | 2 | 1 | 0 | gain | 6 | 5 | hit |
| closed | 2 | 1 | 0 | Q7 | 6 | 7 | hit |
| closed | 2 | 1 | 0 | text | 3 | 4 | hit |
| closed | 2 | 1 | 0 | Q1 | 3 | 6 | hit |
| closed | 2 | 1 | 0 | DS | 3 | 4 | hit |
| old | 1 | 2 | None | gain | 6 | 5 | ambiguous |
| old | 1 | 2 | None | Q7 | 6 | 7 | ambiguous |
| old | 1 | 2 | None | text | 6 | 7 | ambiguous |
| old | 1 | 2 | None | Q1 | 3 | 6 | ambiguous |
| old | 1 | 2 | None | DS | 8 | 3 | ambiguous |
| old | 2 | 1 | 0 | gain | 6 | 5 | hit |
| old | 2 | 1 | 0 | Q7 | 6 | 7 | hit |
| old | 2 | 1 | 0 | text | 3 | 4 | hit |
| old | 2 | 1 | 0 | Q1 | 3 | 6 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## kebab-case · main · repair

[Parent](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/index.js) · [Later](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/index.js) · [Commit](https://github.com/joakimbeng/kebab-case/commit/9bdc83b782d9b93135d21275b0a215f7cd814680)

The cited flag handling corresponds to this lowercase initial letter. The old run is unavailable.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["ølÜberÅh"]` | `"øl-über-åh"` | `"øl-über-åh"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L26-L26) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L31-L31) |
| 1 | `["webkitTransform",false]` | — | `"webkit-transform"` | [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L26-L26) |
| 2 | `["hello World!"]` | `"hello -world!"` | `"hello -world!"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L7-L7) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L7-L7) |
| 3 | `["-- hello world --"]` | `"-- hello world --"` | `"-- hello world --"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L12-L12) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L12-L12) |
| 4 | `["helloWorld"]` | `"hello-world"` | `"hello-world"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L6-L6) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L6-L6) |
| 5 | `["Mr. Kebab"]` | `"-mr. -kebab"` | `"-mr. -kebab"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L17-L17) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L17-L17) |
| 6 | `["Mr. Kebab",false]` | `"mr. -kebab"` | `"mr. -kebab"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L22-L22) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L22-L22) |
| 7 | `["mr. Kebab",false]` | — | `"mr. -kebab"` | [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L27-L27) |
| 8 | `["WebkitTransform"]` | `"-webkit-transform"` | `"-webkit-transform"` | [old](https://github.com/joakimbeng/kebab-case/blob/53198a402e5a5569643b34a3031281c1fa7e0fea/test.js#L16-L16) / [assertion](https://github.com/joakimbeng/kebab-case/blob/9bdc83b782d9b93135d21275b0a215f7cd814680/test.js#L16-L16) |

Excluded · nonordinary earlier target

## snakecase · main · feature

[Parent](https://github.com/jonschlinkert/snakecase/blob/f1ffc21d9464a6d0756e514a8040d53afc8ae9b9/index.js) · [Later](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/index.js) · [Commit](https://github.com/jonschlinkert/snakecase/commit/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac)

Adds an uppercase option.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[" FooBarBaz"]` | `"foo_bar_baz"` | `"foo_bar_baz"` | [old](https://github.com/jonschlinkert/snakecase/blob/f1ffc21d9464a6d0756e514a8040d53afc8ae9b9/test/test.js#L49-L49) / [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L50-L50) |
| 1 | `[" fooBarBaz",{"uppercase":true}]` | `"foo_bar_baz"` | `"FOO_BAR_BAZ"` | [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L81-L81) |
| 2 | `["  foo  bar   baz  "]` | `"foo_bar_baz"` | `"foo_bar_baz"` | [old](https://github.com/jonschlinkert/snakecase/blob/f1ffc21d9464a6d0756e514a8040d53afc8ae9b9/test/test.js#L26-L26) / [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L27-L27) |
| 3 | `[" fooBarBaz"]` | `"foo_bar_baz"` | `"foo_bar_baz"` | [old](https://github.com/jonschlinkert/snakecase/blob/f1ffc21d9464a6d0756e514a8040d53afc8ae9b9/test/test.js#L50-L50) / [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L51-L51) |
| 4 | `["We saw a UFO",{"preserveConsecutiveUppercase":true}]` | `"we_saw_a_ufo"` | `"we_saw_a_ufo"` | [old](https://github.com/jonschlinkert/snakecase/blob/f1ffc21d9464a6d0756e514a8040d53afc8ae9b9/test/test.js#L43-L43) / [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L44-L44) |
| 5 | `["FooBarBaz"]` | `"foo_bar_baz"` | `"foo_bar_baz"` | [old](https://github.com/jonschlinkert/snakecase/blob/f1ffc21d9464a6d0756e514a8040d53afc8ae9b9/test/test.js#L48-L48) / [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L49-L49) |
| 6 | `["FooBarBaz",{"uppercase":true}]` | `"foo_bar_baz"` | `"FOO_BAR_BAZ"` | [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L79-L79) |
| 7 | `["fooBarBaz",{"uppercase":true}]` | `"foo_bar_baz"` | `"FOO_BAR_BAZ"` | [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L78-L78) |
| 8 | `[" FooBarBaz",{"uppercase":true}]` | `"foo_bar_baz"` | `"FOO_BAR_BAZ"` | [assertion](https://github.com/jonschlinkert/snakecase/blob/dee5c5b5ce19c78fcf71c04c3d71b937ddff13ac/test/test.js#L80-L80) |

Restricted proposals · words / trim / lower

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 4 | 1 | gain | 8 | 6 | hit |
| closed | 1 | 4 | 1 | Q7 | 6 | 7 | ambiguous |
| closed | 1 | 4 | 1 | text | 6 | 7 | ambiguous |
| closed | 1 | 4 | 1 | Q1 | 7 | 8 | hit |
| closed | 1 | 4 | 1 | DS | 3 | 4 | ambiguous |
| closed | 2 | 4 | 0 | gain | 8 | 6 | hit |
| closed | 2 | 4 | 0 | Q7 | 4 | 6 | hit |
| closed | 2 | 4 | 0 | text | 8 | 6 | hit |
| closed | 2 | 4 | 0 | Q1 | 3 | 7 | hit |
| closed | 2 | 4 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 8 | 4 | refuted |
| old | 1 | 1 | None | Q7 | 6 | 7 | refuted |
| old | 1 | 1 | None | text | 6 | 7 | refuted |
| old | 1 | 1 | None | Q1 | 7 | 6 | refuted |
| old | 1 | 1 | None | DS | 3 | 4 | wrong |
| old | 2 | 1 | 0 | gain | 3 | 5 | hit |
| old | 2 | 1 | 0 | Q7 | 4 | 5 | hit |
| old | 2 | 1 | 0 | text | 8 | 6 | refuted |
| old | 2 | 1 | 0 | Q1 | 3 | 7 | refuted |
| old | 2 | 1 | 0 | DS | 3 | 5 | hit |

## eastasianwidth · confirmation · repair

[Parent](https://github.com/komagata/eastasianwidth/blob/0dc5465c03c4861ba9a510362d3fe0e65a1684a8/eastasianwidth.js) · [Later](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/eastasianwidth.js) · [Commit](https://github.com/komagata/eastasianwidth/commit/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b)

The change references correct handling of surrogate pairs. The chosen target is stable.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["あいうえお",-1,10]` | `"お"` | `"お"` | [old](https://github.com/komagata/eastasianwidth/blob/0dc5465c03c4861ba9a510362d3fe0e65a1684a8/test/test.js#L103-L103) / [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L103-L103) |
| 1 | `["a𩸽b",1,4]` | `"𩸽b"` | `"𩸽b"` | [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L125-L125) |
| 2 | `["あいうえお",0,1]` | `""` | `""` | [old](https://github.com/komagata/eastasianwidth/blob/0dc5465c03c4861ba9a510362d3fe0e65a1684a8/test/test.js#L100-L100) / [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L100-L100) |
| 3 | `["あいうえお",2,-2]` | `"いうえ"` | `"いうえ"` | [old](https://github.com/komagata/eastasianwidth/blob/0dc5465c03c4861ba9a510362d3fe0e65a1684a8/test/test.js#L96-L96) / [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L96-L96) |
| 4 | `["abcdefg",5,-1]` | `"f"` | `"f"` | [old](https://github.com/komagata/eastasianwidth/blob/0dc5465c03c4861ba9a510362d3fe0e65a1684a8/test/test.js#L110-L110) / [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L110-L110) |
| 5 | `["あいうえお",1,9]` | `"あいうえ"` | `"あいうえ"` | [old](https://github.com/komagata/eastasianwidth/blob/0dc5465c03c4861ba9a510362d3fe0e65a1684a8/test/test.js#L101-L101) / [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L101-L101) |
| 6 | `["a𩸽b",2,4]` | `""` | `"𩸽b"` | [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L129-L129) |
| 7 | `["a𩸽b",0,3]` | `"a𩸽b"` | `"a𩸽"` | [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L124-L124) |
| 8 | `["a𩸽b",0,2]` | `"a𩸽b"` | `"a"` | [assertion](https://github.com/komagata/eastasianwidth/blob/0f2098de9bdeb4afd5bde03d580a28cbbf06e43b/test/test.js#L128-L128) |

Restricted proposals · single / noPrecision / asNumber

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 0 | gain | 6 | 8 | hit |
| closed | 1 | 2 | 0 | Q7 | 6 | 7 | hit |
| closed | 1 | 2 | 0 | text | 6 | 7 | hit |
| closed | 1 | 2 | 0 | Q1 | 3 | 8 | hit |
| closed | 1 | 2 | 0 | DS | 3 | 4 | hit |
| closed | 2 | 2 | 0 | gain | 8 | 5 | hit |
| closed | 2 | 2 | 0 | Q7 | 5 | 3 | hit |
| closed | 2 | 2 | 0 | text | 5 | 7 | hit |
| closed | 2 | 2 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 2 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | 0 | gain | 6 | 8 | refuted |
| old | 1 | 1 | 0 | Q7 | 6 | 7 | refuted |
| old | 1 | 1 | 0 | text | 6 | 7 | refuted |
| old | 1 | 1 | 0 | Q1 | 3 | 4 | hit |
| old | 1 | 1 | 0 | DS | 3 | 4 | hit |
| old | 2 | 1 | 0 | gain | 5 | 3 | hit |
| old | 2 | 1 | 0 | Q7 | 5 | 3 | hit |
| old | 2 | 1 | 0 | text | 5 | 7 | refuted |
| old | 2 | 1 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## word-count · main · repair

[Parent](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/index.js) · [Later](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/index.js) · [Commit](https://github.com/lepture/word-count/commit/7d0be9d2a40427625853df750536496b3851cbaf)

Upstream identifies incorrect Cyrillic word counting. A truthiness assertion does not establish the exact number.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["سلام سلام."]` | `2` | `2` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L23-L23) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L23-L23) |
| 1 | `["три образца слова"]` | `0` | `3` | [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L39-L39) |
| 2 | `["this is 中文"]` | `4` | `4` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L11-L11) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L11-L11) |
| 3 | `["this это"]` | `1` | `2` | [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L35-L35) |
| 4 | `["داد فارسی ۱۲۳۱۲۳"]` | `3` | `3` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L31-L31) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L31-L31) |
| 5 | `["中文is this"]` | `4` | `4` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L15-L15) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L15-L15) |
| 6 | `["\"- - - - - - - - - - - - - -\""]` | `0` | `0` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L35-L35) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L43-L43) |
| 7 | `["this لغة"]` | `2` | `2` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L27-L27) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L27-L27) |
| 8 | `["this中文is a 单词"]` | `7` | `7` | [old](https://github.com/lepture/word-count/blob/3ede366e08b285356857787d60ac8da766360520/test.js#L19-L19) / [assertion](https://github.com/lepture/word-count/blob/7d0be9d2a40427625853df750536496b3851cbaf/test.js#L19-L19) |

Excluded · later assertion mismatch, shared assertion mismatch

## is-numeric · confirmation · feature

[Parent](https://github.com/miguelmota/is-numeric/blob/bcff14143c5d9e2c553d7a621c4c6c17fbcbefb2/is-numeric.js) · [Later](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/is-numeric.js) · [Commit](https://github.com/miguelmota/is-numeric/commit/873716c11ad0f1260a964de7d195db04f1af497d)

Adds a whitespace-trimming option.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[false]` | `false` | `false` | [old](https://github.com/miguelmota/is-numeric/blob/bcff14143c5d9e2c553d7a621c4c6c17fbcbefb2/test/is-numeric.js#L39-L39) / [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L39-L39) |
| 1 | `[" 1e10 ",{"trim":false}]` | `true` | `false` | [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L50-L50) |
| 2 | `[0]` | `true` | `true` | [old](https://github.com/miguelmota/is-numeric/blob/bcff14143c5d9e2c553d7a621c4c6c17fbcbefb2/test/is-numeric.js#L9-L9) / [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L9-L9) |
| 3 | `["#10"]` | `false` | `false` | [old](https://github.com/miguelmota/is-numeric/blob/bcff14143c5d9e2c553d7a621c4c6c17fbcbefb2/test/is-numeric.js#L30-L30) / [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L30-L30) |
| 4 | `["-123"]` | `true` | `true` | [old](https://github.com/miguelmota/is-numeric/blob/bcff14143c5d9e2c553d7a621c4c6c17fbcbefb2/test/is-numeric.js#L15-L15) / [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L15-L15) |
| 5 | `[" "]` | `false` | `false` | [old](https://github.com/miguelmota/is-numeric/blob/bcff14143c5d9e2c553d7a621c4c6c17fbcbefb2/test/is-numeric.js#L37-L37) / [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L37-L37) |
| 6 | `["  -3",{"trim":false}]` | `true` | `false` | [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L47-L47) |
| 7 | `["3 ",{"trim":false}]` | `true` | `false` | [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L48-L48) |
| 8 | `["  3 ",{"trim":false}]` | `true` | `false` | [assertion](https://github.com/miguelmota/is-numeric/blob/873716c11ad0f1260a964de7d195db04f1af497d/test/is-numeric.js#L49-L49) |

Restricted proposals · trim / single / asNumber

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 5 | 1 | gain | 8 | 7 | hit |
| closed | 1 | 5 | 1 | Q7 | 6 | 7 | hit |
| closed | 1 | 5 | 1 | text | 6 | 8 | hit |
| closed | 1 | 5 | 1 | Q1 | 8 | 6 | hit |
| closed | 1 | 5 | 1 | DS | 3 | 4 | ambiguous |
| closed | 2 | 5 | 0 | gain | 8 | 7 | hit |
| closed | 2 | 5 | 0 | Q7 | 6 | 8 | hit |
| closed | 2 | 5 | 0 | text | 8 | 6 | hit |
| closed | 2 | 5 | 0 | Q1 | 8 | 7 | hit |
| closed | 2 | 5 | 0 | DS | 3 | 4 | hit |
| old | 1 | 2 | None | gain | 5 | 8 | refuted |
| old | 1 | 2 | None | Q7 | 6 | 7 | refuted |
| old | 1 | 2 | None | text | 6 | 8 | refuted |
| old | 1 | 2 | None | Q1 | 8 | 6 | refuted |
| old | 1 | 2 | None | DS | 3 | 4 | wrong |
| old | 2 | 2 | 0 | gain | 5 | 4 | hit |
| old | 2 | 2 | 0 | Q7 | 6 | 4 | refuted |
| old | 2 | 2 | 0 | text | 8 | 6 | refuted |
| old | 2 | 2 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 2 | 0 | DS | 3 | 4 | hit |

## timestring · main · repair

[Parent](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/index.js) · [Later](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/index.js) · [Commit](https://github.com/mike182uk/timestring/commit/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed)

The change names number conversion. The old selected return is unavailable.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["5m","s"]` | `300` | `300` | [old](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/test.js#L65-L65) / [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L65-L65) |
| 1 | `["600000","m"]` | — | `10` | [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L109-L109) |
| 2 | `["500ms"]` | `0.5` | `0.5` | [old](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/test.js#L8-L8) / [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L8-L8) |
| 3 | `["5m","m"]` | `5` | `5` | [old](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/test.js#L66-L66) / [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L66-L66) |
| 4 | `["1d"]` | `86400` | `86400` | [old](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/test.js#L12-L12) / [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L12-L12) |
| 5 | `["1.5 hours"]` | `5400` | `5400` | [old](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/test.js#L101-L101) / [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L101-L101) |
| 6 | `[300000]` | — | `300` | [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L107-L107) |
| 7 | `["1mth"]` | `2629800` | `2629800` | [old](https://github.com/mike182uk/timestring/blob/6e578000b3aadd2d073bdc991f899ae8773d15a9/test.js#L14-L14) / [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L14-L14) |
| 8 | `[5000.006]` | — | `5` | [assertion](https://github.com/mike182uk/timestring/blob/b35e4ba27b36e527ba73a7f8e9065e4dea49c6ed/test.js#L108-L108) |

Excluded · nonordinary earlier target

## to-boolean · main · uncertain

[Parent](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/index.js) · [Later](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/index.js) · [Commit](https://github.com/rafaelrinaldi/to-boolean/commit/5101e7d85eac01c2fdeff046c84389a0a9ba05d1)

A new truth policy for numeric strings is ambiguous.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["n"]` | `false` | `false` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L14-L14) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L15-L15) |
| 1 | `["1"]` | `false` | `true` | [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L10-L10) |
| 2 | `["no"]` | `false` | `false` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L15-L15) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L16-L16) |
| 3 | `[""]` | `false` | `false` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L17-L17) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L18-L18) |
| 4 | `["false"]` | `false` | `false` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L16-L16) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L17-L17) |
| 5 | `["true"]` | `true` | `true` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L9-L9) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L9-L9) |
| 6 | `["yes"]` | `true` | `true` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L8-L8) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L8-L8) |
| 7 | `["0"]` | `false` | `false` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L19-L19) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L20-L20) |
| 8 | `["        "]` | `false` | `false` | [old](https://github.com/rafaelrinaldi/to-boolean/blob/19677a6607a9b509cfae97b7f57f04fa17ac06b7/test.js#L18-L18) / [assertion](https://github.com/rafaelrinaldi/to-boolean/blob/5101e7d85eac01c2fdeff046c84389a0a9ba05d1/test.js#L19-L19) |

Restricted proposals · trim / single / words

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | None | gain | 7 | 3 | ambiguous |
| closed | 1 | 2 | None | Q7 | 4 | 5 | ambiguous |
| closed | 1 | 2 | None | text | 3 | 5 | ambiguous |
| closed | 1 | 2 | None | Q1 | 4 | 5 | ambiguous |
| closed | 1 | 2 | None | DS | 3 | 4 | ambiguous |
| closed | 2 | 1 | 0 | gain | 3 | 6 | hit |
| closed | 2 | 1 | 0 | Q7 | 4 | 3 | hit |
| closed | 2 | 1 | 0 | text | 3 | 4 | hit |
| closed | 2 | 1 | 0 | Q1 | 4 | 5 | hit |
| closed | 2 | 1 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 7 | 3 | wrong |
| old | 1 | 1 | None | Q7 | 3 | 4 | wrong |
| old | 1 | 1 | None | text | 3 | 5 | wrong |
| old | 1 | 1 | None | Q1 | 4 | 5 | wrong |
| old | 1 | 1 | None | DS | 3 | 4 | wrong |
| old | 2 | 1 | 0 | gain | 3 | 6 | hit |
| old | 2 | 1 | 0 | Q7 | 4 | 3 | hit |
| old | 2 | 1 | 0 | text | 3 | 4 | hit |
| old | 2 | 1 | 0 | Q1 | 4 | 5 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## from-exponential · main · repair

[Parent](https://github.com/shrpne/from-exponential/blob/f36bfc8a61ec79ae3f2744d61efa4db30ffd5cb4/src/index.js) · [Later](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/src/index.js) · [Commit](https://github.com/shrpne/from-exponential/commit/8c30eead98296b4a47a8aa251da46ca190d662ec)

Explicit fix to negative scientific exponents.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["0.123e-1"]` | `"0.0123"` | `"0.0123"` | [old](https://github.com/shrpne/from-exponential/blob/f36bfc8a61ec79ae3f2744d61efa4db30ffd5cb4/test/index.test.js#L25-L25) / [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L25-L25) |
| 1 | `["-12.123e-5"]` | `"-0.000012123"` | `"-0.00012123"` | [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L42-L42) |
| 2 | `[-1.23e-11]` | `"-0.0000000000123"` | `"-0.0000000000123"` | [old](https://github.com/shrpne/from-exponential/blob/f36bfc8a61ec79ae3f2744d61efa4db30ffd5cb4/test/index.test.js#L17-L17) / [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L17-L17) |
| 3 | `["123.123e-5"]` | `"0.0000123123"` | `"0.00123123"` | [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L31-L31) |
| 4 | `["-123.123e-5"]` | `"-0.0000123123"` | `"-0.00123123"` | [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L44-L44) |
| 5 | `["-123.123e+2"]` | `"-12312.3"` | `"-12312.3"` | [old](https://github.com/shrpne/from-exponential/blob/f36bfc8a61ec79ae3f2744d61efa4db30ffd5cb4/test/index.test.js#L40-L40) / [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L46-L46) |
| 6 | `["-123.123e-1"]` | `"-12.3123"` | `"-12.3123"` | [old](https://github.com/shrpne/from-exponential/blob/f36bfc8a61ec79ae3f2744d61efa4db30ffd5cb4/test/index.test.js#L38-L38) / [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L43-L43) |
| 7 | `["123.123e+0"]` | `"123.123"` | `"123.123"` | [old](https://github.com/shrpne/from-exponential/blob/f36bfc8a61ec79ae3f2744d61efa4db30ffd5cb4/test/index.test.js#L31-L31) / [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L34-L34) |
| 8 | `["1.123e-5"]` | `"0.00001123"` | `"0.00001123"` | [assertion](https://github.com/shrpne/from-exponential/blob/8c30eead98296b4a47a8aa251da46ca190d662ec/test/index.test.js#L27-L27) |

Restricted proposals · asNumber / single / unsigned

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 1 | gain | 4 | 3 | hit |
| closed | 1 | 2 | 1 | Q7 | 4 | 3 | hit |
| closed | 1 | 2 | 1 | text | 4 | 3 | hit |
| closed | 1 | 2 | 1 | Q1 | 3 | 4 | hit |
| closed | 1 | 2 | 1 | DS | 3 | 4 | hit |
| closed | 2 | 6 | None | gain | 4 | 6 | ambiguous |
| closed | 2 | 6 | None | Q7 | 6 | 4 | ambiguous |
| closed | 2 | 6 | None | text | 6 | 8 | ambiguous |
| closed | 2 | 6 | None | Q1 | 3 | 4 | ambiguous |
| closed | 2 | 6 | None | DS | 3 | 5 | ambiguous |
| old | 1 | 2 | 1 | gain | 4 | 3 | hit |
| old | 1 | 2 | 1 | Q7 | 4 | 3 | hit |
| old | 1 | 2 | 1 | text | 4 | 3 | hit |
| old | 1 | 2 | 1 | Q1 | 4 | 3 | hit |
| old | 1 | 2 | 1 | DS | 3 | 4 | hit |
| old | 2 | 4 | 1 | gain | 4 | 6 | hit |
| old | 2 | 4 | 1 | Q7 | 6 | 4 | hit |
| old | 2 | 4 | 1 | text | 6 | 8 | ambiguous |
| old | 2 | 4 | 1 | Q1 | 3 | 4 | hit |
| old | 2 | 4 | 1 | DS | 3 | 4 | hit |

## has-flag · main · feature

[Parent](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/index.js) · [Later](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/index.js) · [Commit](https://github.com/sindresorhus/has-flag/commit/ef1d3a9ccfb8c4a58268ddfef9b9556501527847)

Adds short flag support.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["unicorn",["--foo","--","--unicorn"]]` | `false` | `false` | [old](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/test.js#L9-L9) / [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L11-L11) |
| 1 | `["-u",["-f","-u","-b"]]` | `false` | `true` | [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L9-L9) |
| 2 | `["unicorn",["--foo"]]` | `false` | `false` | [old](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/test.js#L10-L10) / [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L12-L12) |
| 3 | `["unicorn",["--unicorn","--","--foo"]]` | `true` | `true` | [old](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/test.js#L8-L8) / [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L8-L8) |
| 4 | `["unicorn",["--foo","--unicorn","--bar"]]` | `true` | `true` | [old](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/test.js#L5-L5) / [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L5-L5) |
| 5 | `["u",["-f","-u","-b"]]` | `false` | `false` | [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L13-L13) |
| 6 | `["--unicorn",["--foo","--unicorn","--bar"]]` | `true` | `true` | [old](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/test.js#L6-L6) / [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L6-L6) |
| 7 | `["unicorn=rainbow",["--foo","--unicorn=rainbow","--bar"]]` | `true` | `true` | [old](https://github.com/sindresorhus/has-flag/blob/6ab831c59fafaf017a34d8ff144102f0b3345470/test.js#L7-L7) / [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L7-L7) |
| 8 | `["-u",["-u","--","-f"]]` | `false` | `true` | [assertion](https://github.com/sindresorhus/has-flag/blob/ef1d3a9ccfb8c4a58268ddfef9b9556501527847/test.js#L10-L10) |

Restricted proposals · defaultOptions / single / lower

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 1 | gain | 8 | 5 | hit |
| closed | 1 | 2 | 1 | Q7 | 8 | 5 | hit |
| closed | 1 | 2 | 1 | text | 5 | 8 | hit |
| closed | 1 | 2 | 1 | Q1 | 3 | 4 | ambiguous |
| closed | 1 | 2 | 1 | DS | 3 | 4 | ambiguous |
| closed | 2 | 2 | 0 | gain | 8 | 3 | hit |
| closed | 2 | 2 | 0 | Q7 | 3 | 4 | hit |
| closed | 2 | 2 | 0 | text | 3 | 6 | hit |
| closed | 2 | 2 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 2 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | None | gain | 8 | 5 | refuted |
| old | 1 | 1 | None | Q7 | 5 | 8 | refuted |
| old | 1 | 1 | None | text | 5 | 8 | refuted |
| old | 1 | 1 | None | Q1 | 3 | 4 | wrong |
| old | 1 | 1 | None | DS | 3 | 4 | wrong |
| old | 2 | 1 | 0 | gain | 3 | 4 | hit |
| old | 2 | 1 | 0 | Q7 | 3 | 4 | hit |
| old | 2 | 1 | 0 | text | 3 | 6 | hit |
| old | 2 | 1 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | hit |

## hex-rgb · main · feature

[Parent](https://github.com/sindresorhus/hex-rgb/blob/70f665a7f81604ed5487ba310f2f11052f0024cd/index.js) · [Later](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/index.js) · [Commit](https://github.com/sindresorhus/hex-rgb/commit/24fdfecc6329c93558562ecde1953eff86d9ea19)

Adds alpha override.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["#cd2222cc"]` | `{"alpha":0.8,"blue":34,"green":34,"red":205}` | `{"alpha":0.8,"blue":34,"green":34,"red":205}` | [old](https://github.com/sindresorhus/hex-rgb/blob/70f665a7f81604ed5487ba310f2f11052f0024cd/test.js#L30-L30) / [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L32-L32) |
| 1 | `["#4183c488",{"alpha":0.8}]` | `{"alpha":0.5333333333333333,"blue":196,"green":131,"red":65}` | `{"alpha":0.8,"blue":196,"green":131,"red":65}` | [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L27-L27) |
| 2 | `["4183c4"]` | `{"alpha":1,"blue":196,"green":131,"red":65}` | `{"alpha":1,"blue":196,"green":131,"red":65}` | [old](https://github.com/sindresorhus/hex-rgb/blob/70f665a7f81604ed5487ba310f2f11052f0024cd/test.js#L27-L27) / [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L28-L28) |
| 3 | `["#22222299"]` | `{"alpha":0.6,"blue":34,"green":34,"red":34}` | `{"alpha":0.6,"blue":34,"green":34,"red":34}` | [old](https://github.com/sindresorhus/hex-rgb/blob/70f665a7f81604ed5487ba310f2f11052f0024cd/test.js#L29-L29) / [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L31-L31) |
| 4 | `["#4183c488"]` | `{"alpha":0.5333333333333333,"blue":196,"green":131,"red":65}` | `{"alpha":0.5333333333333333,"blue":196,"green":131,"red":65}` | [old](https://github.com/sindresorhus/hex-rgb/blob/70f665a7f81604ed5487ba310f2f11052f0024cd/test.js#L26-L26) / [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L26-L26) |
| 5 | `["#000f"]` | `{"alpha":1,"blue":0,"green":0,"red":0}` | `{"alpha":1,"blue":0,"green":0,"red":0}` | [old](https://github.com/sindresorhus/hex-rgb/blob/70f665a7f81604ed5487ba310f2f11052f0024cd/test.js#L28-L28) / [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L29-L29) |
| 6 | `["#000",{"alpha":0.5}]` | `{"alpha":1,"blue":0,"green":0,"red":0}` | `{"alpha":0.5,"blue":0,"green":0,"red":0}` | [assertion](https://github.com/sindresorhus/hex-rgb/blob/24fdfecc6329c93558562ecde1953eff86d9ea19/test.js#L30-L30) |

Restricted proposals · single / defaultOptions / asNumber

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 2 | 1 | gain | 6 | 4 | hit |
| closed | 1 | 2 | 1 | Q7 | 4 | 3 | ambiguous |
| closed | 1 | 2 | 1 | text | 4 | 3 | ambiguous |
| closed | 1 | 2 | 1 | Q1 | 4 | 6 | hit |
| closed | 1 | 2 | 1 | DS | 6 | 5 | hit |
| closed | 2 | 2 | 0 | gain | 6 | 4 | hit |
| closed | 2 | 2 | 0 | Q7 | 4 | 3 | hit |
| closed | 2 | 2 | 0 | text | 4 | 3 | hit |
| closed | 2 | 2 | 0 | Q1 | 4 | 6 | hit |
| closed | 2 | 2 | 0 | DS | 4 | 3 | hit |
| old | 1 | 1 | None | gain | 6 | 4 | refuted |
| old | 1 | 1 | None | Q7 | 4 | 3 | wrong |
| old | 1 | 1 | None | text | 4 | 3 | wrong |
| old | 1 | 1 | None | Q1 | 4 | 6 | refuted |
| old | 1 | 1 | None | DS | 4 | 6 | refuted |
| old | 2 | 1 | 0 | gain | 4 | 5 | hit |
| old | 2 | 1 | 0 | Q7 | 4 | 3 | hit |
| old | 2 | 1 | 0 | text | 4 | 3 | hit |
| old | 2 | 1 | 0 | Q1 | 4 | 6 | refuted |
| old | 2 | 1 | 0 | DS | 4 | 5 | hit |

## leven · main · feature

[Parent](https://github.com/sindresorhus/leven/blob/a94ecd152831d62cbf67931d17786d498305056d/index.js) · [Later](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/index.js) · [Commit](https://github.com/sindresorhus/leven/commit/a9c46dff10b5edad8a3bc210edc1e19756d10e9a)

Introduces the early termination distance option.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["ac","bc"]` | `1` | `1` | [old](https://github.com/sindresorhus/leven/blob/a94ecd152831d62cbf67931d17786d498305056d/test.js#L7-L7) / [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L7-L7) |
| 1 | `["","abc",{"maxDistance":2}]` | `3` | `2` | [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L40-L40) |
| 2 | `["因為我是中國人所以我會說中文","因為我是英國人所以我會說英文"]` | `2` | `2` | [old](https://github.com/sindresorhus/leven/blob/a94ecd152831d62cbf67931d17786d498305056d/test.js#L18-L18) / [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L18-L18) |
| 3 | `["kitten","sitting",{"maxDistance":2}]` | `3` | `2` | [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L31-L31) |
| 4 | `["abcdefghijklmnopqrstuvwxyz","1234567890",{"maxDistance":3}]` | `26` | `3` | [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L47-L47) |
| 5 | `["verylongstringhere","completelydifferent",{"maxDistance":1}]` | `15` | `1` | [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L48-L48) |
| 6 | `["sturgeon","urgently"]` | `6` | `6` | [old](https://github.com/sindresorhus/leven/blob/a94ecd152831d62cbf67931d17786d498305056d/test.js#L15-L15) / [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L15-L15) |
| 7 | `["xabxcdxxefxgx","abcdefg"]` | `6` | `6` | [old](https://github.com/sindresorhus/leven/blob/a94ecd152831d62cbf67931d17786d498305056d/test.js#L12-L12) / [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L12-L12) |
| 8 | `["kitten","sitting"]` | `3` | `3` | [old](https://github.com/sindresorhus/leven/blob/a94ecd152831d62cbf67931d17786d498305056d/test.js#L9-L9) / [assertion](https://github.com/sindresorhus/leven/blob/a9c46dff10b5edad8a3bc210edc1e19756d10e9a/test.js#L9-L9) |

Restricted proposals · reverse / defaultOptions / single

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 4 | None | gain | 3 | 4 | ambiguous |
| closed | 1 | 4 | None | Q7 | 3 | 4 | ambiguous |
| closed | 1 | 4 | None | text | 3 | 4 | ambiguous |
| closed | 1 | 4 | None | Q1 | 3 | 4 | ambiguous |
| closed | 1 | 4 | None | DS | 3 | 4 | ambiguous |
| closed | 2 | 4 | None | gain | 3 | 8 | ambiguous |
| closed | 2 | 4 | None | Q7 | 3 | 4 | ambiguous |
| closed | 2 | 4 | None | text | 8 | 3 | ambiguous |
| closed | 2 | 4 | None | Q1 | 3 | 8 | ambiguous |
| closed | 2 | 4 | None | DS | 3 | 4 | ambiguous |
| old | 1 | 1 | None | gain | 3 | 4 | refuted |
| old | 1 | 1 | None | Q7 | 3 | 5 | refuted |
| old | 1 | 1 | None | text | 3 | 4 | refuted |
| old | 1 | 1 | None | Q1 | 3 | 8 | refuted |
| old | 1 | 1 | None | DS | 3 | 4 | refuted |
| old | 2 | 2 | None | gain | 8 | 6 | ambiguous |
| old | 2 | 2 | None | Q7 | 3 | 4 | refuted |
| old | 2 | 2 | None | text | 8 | 3 | refuted |
| old | 2 | 2 | None | Q1 | 3 | 8 | refuted |
| old | 2 | 2 | None | DS | 3 | 4 | refuted |

## plur · main · feature

[Parent](https://github.com/sindresorhus/plur/blob/33c45613ebbcc62b1a8ef2259c7204fdf1b8251d/index.js) · [Later](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/index.js) · [Commit](https://github.com/sindresorhus/plur/commit/794577c0964f94c03bf193c7e7b344e0139a95ac)

Adds irregular plural support. Prior coverage is unclear.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["batch",2]` | `"batches"` | `"batches"` | [old](https://github.com/sindresorhus/plur/blob/33c45613ebbcc62b1a8ef2259c7204fdf1b8251d/test.js#L15-L15) / [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L15-L15) |
| 1 | `["wife",2]` | `"wifes"` | `"wives"` | [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L27-L27) |
| 2 | `["guppy",2]` | `"guppies"` | `"guppies"` | [old](https://github.com/sindresorhus/plur/blob/33c45613ebbcc62b1a8ef2259c7204fdf1b8251d/test.js#L17-L17) / [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L17-L17) |
| 3 | `["unicorn",2]` | `"unicorns"` | `"unicorns"` | [old](https://github.com/sindresorhus/plur/blob/33c45613ebbcc62b1a8ef2259c7204fdf1b8251d/test.js#L8-L8) / [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L8-L8) |
| 4 | `["shelf",2]` | `"shelfs"` | `"shelves"` | [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L28-L28) |
| 5 | `["box",2]` | `"boxes"` | `"boxes"` | [old](https://github.com/sindresorhus/plur/blob/33c45613ebbcc62b1a8ef2259c7204fdf1b8251d/test.js#L13-L13) / [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L13-L13) |
| 6 | `["fish",2]` | `"fishes"` | `"fish"` | [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L22-L22) |
| 7 | `["tomato",2]` | `"tomatos"` | `"tomatoes"` | [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L25-L25) |
| 8 | `["unicorn",1]` | `"unicorn"` | `"unicorn"` | [old](https://github.com/sindresorhus/plur/blob/33c45613ebbcc62b1a8ef2259c7204fdf1b8251d/test.js#L7-L7) / [assertion](https://github.com/sindresorhus/plur/blob/794577c0964f94c03bf193c7e7b344e0139a95ac/test.js#L7-L7) |

Restricted proposals · reverse / noPrecision / single

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 4 | 1 | gain | 6 | 8 | hit |
| closed | 1 | 4 | 1 | Q7 | 3 | 4 | hit |
| closed | 1 | 4 | 1 | text | 3 | 8 | ambiguous |
| closed | 1 | 4 | 1 | Q1 | 3 | 8 | ambiguous |
| closed | 1 | 4 | 1 | DS | 3 | 4 | hit |
| closed | 2 | 4 | 0 | gain | 6 | 8 | hit |
| closed | 2 | 4 | 0 | Q7 | 3 | 8 | hit |
| closed | 2 | 4 | 0 | text | 3 | 8 | hit |
| closed | 2 | 4 | 0 | Q1 | 3 | 8 | hit |
| closed | 2 | 4 | 0 | DS | 3 | 4 | hit |
| old | 1 | 2 | None | gain | 8 | 6 | refuted |
| old | 1 | 2 | None | Q7 | 3 | 8 | wrong |
| old | 1 | 2 | None | text | 3 | 8 | wrong |
| old | 1 | 2 | None | Q1 | 8 | 3 | wrong |
| old | 1 | 2 | None | DS | 3 | 4 | refuted |
| old | 2 | 2 | 0 | gain | 8 | 6 | refuted |
| old | 2 | 2 | 0 | Q7 | 3 | 8 | hit |
| old | 2 | 2 | 0 | text | 3 | 8 | hit |
| old | 2 | 2 | 0 | Q1 | 3 | 8 | hit |
| old | 2 | 2 | 0 | DS | 3 | 4 | refuted |

## replace-string · main · feature

[Parent](https://github.com/sindresorhus/replace-string/blob/bc14d457a3cffb3a34f0a2e65544132eaf99ab77/index.js) · [Later](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/index.js) · [Commit](https://github.com/sindresorhus/replace-string/commit/abef0c3898047b3660798ead7b8853a9178aa167)

Introduces the fromIndex option.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["foo"]` | `"foo"` | `"foo"` | [old](https://github.com/sindresorhus/replace-string/blob/bc14d457a3cffb3a34f0a2e65544132eaf99ab77/test.js#L9-L9) / [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L9-L9) |
| 1 | `["foo foo foo foo foo","foo","bar",{"fromIndex":1}]` | `"bar bar bar bar bar"` | `"foo bar bar bar bar"` | [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L29-L29) |
| 2 | `["My friend has a 🐑. I want a 🐑 too!","🐑","🦄"]` | `"My friend has a 🦄. I want a 🦄 too!"` | `"My friend has a 🦄. I want a 🦄 too!"` | [old](https://github.com/sindresorhus/replace-string/blob/bc14d457a3cffb3a34f0a2e65544132eaf99ab77/test.js#L13-L16) / [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L13-L16) |
| 3 | `["foo bar foo","bar","foo"]` | `"foo foo foo"` | `"foo foo foo"` | [old](https://github.com/sindresorhus/replace-string/blob/bc14d457a3cffb3a34f0a2e65544132eaf99ab77/test.js#L5-L5) / [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L5-L5) |
| 4 | `["foo","foo","bar",{"fromIndex":-100}]` | `"bar"` | `"bar"` | [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L28-L28) |
| 5 | `["foo",3,3]` | `"foo"` | `"foo"` | [old](https://github.com/sindresorhus/replace-string/blob/bc14d457a3cffb3a34f0a2e65544132eaf99ab77/test.js#L11-L11) / [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L11-L11) |
| 6 | `["foo",3,3,{"fromIndex":100}]` | `"foo"` | `"foo"` | [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L27-L27) |
| 7 | `["","bar","foo"]` | `""` | `""` | [old](https://github.com/sindresorhus/replace-string/blob/bc14d457a3cffb3a34f0a2e65544132eaf99ab77/test.js#L6-L6) / [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L6-L6) |
| 8 | `["bar foo","foo","bar",{"fromIndex":5}]` | `"bar bar"` | `"bar foo"` | [assertion](https://github.com/sindresorhus/replace-string/blob/abef0c3898047b3660798ead7b8853a9178aa167/test.js#L30-L30) |

Restricted proposals · single / noPrecision / defaultOptions

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 6 | 2 | gain | 8 | 4 | hit |
| closed | 1 | 6 | 2 | Q7 | 4 | 3 | ambiguous |
| closed | 1 | 6 | 2 | text | 3 | 4 | ambiguous |
| closed | 1 | 6 | 2 | Q1 | 8 | 7 | ambiguous |
| closed | 1 | 6 | 2 | DS | 3 | 8 | hit |
| closed | 2 | 12 | None | gain | 3 | 7 | ambiguous |
| closed | 2 | 12 | None | Q7 | 4 | 3 | ambiguous |
| closed | 2 | 12 | None | text | 3 | 7 | ambiguous |
| closed | 2 | 12 | None | Q1 | 8 | 7 | ambiguous |
| closed | 2 | 12 | None | DS | 7 | 3 | ambiguous |
| old | 1 | 4 | None | gain | 8 | 4 | refuted |
| old | 1 | 4 | None | Q7 | 4 | 3 | wrong |
| old | 1 | 4 | None | text | 3 | 4 | wrong |
| old | 1 | 4 | None | Q1 | 8 | 3 | refuted |
| old | 1 | 4 | None | DS | 7 | 3 | wrong |
| old | 2 | 7 | None | gain | 3 | 7 | ambiguous |
| old | 2 | 7 | None | Q7 | 3 | 4 | ambiguous |
| old | 2 | 7 | None | text | 3 | 7 | ambiguous |
| old | 2 | 7 | None | Q1 | 8 | 3 | refuted |
| old | 2 | 7 | None | DS | 7 | 3 | ambiguous |

## rgb-hex · main · feature

[Parent](https://github.com/sindresorhus/rgb-hex/blob/19cb8cfd7b354808088d66f752d10f8ec6c8fa43/index.js) · [Later](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/index.js) · [Commit](https://github.com/sindresorhus/rgb-hex/commit/c638bbd234778c17220d5d9b50e92402adaa2b8a)

Adds an alpha channel.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["rgb(40, 42, 54)"]` | `"282a36"` | `"282a36"` | [old](https://github.com/sindresorhus/rgb-hex/blob/19cb8cfd7b354808088d66f752d10f8ec6c8fa43/test.js#L8-L8) / [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L8-L8) |
| 1 | `[0,0,0,0.5]` | `"000000"` | `"00000080"` | [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L10-L10) |
| 2 | `[65,131,196]` | `"4183c4"` | `"4183c4"` | [old](https://github.com/sindresorhus/rgb-hex/blob/19cb8cfd7b354808088d66f752d10f8ec6c8fa43/test.js#L6-L6) / [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L6-L6) |
| 3 | `[0,0,0,"100%"]` | `"000000"` | `"000000ff"` | [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L12-L12) |
| 4 | `["255 154 253, 0.8"]` | `"ff9afd"` | `"ff9afdcc"` | [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L14-L14) |
| 5 | `["160 82 45 .4"]` | `"a0522d"` | `"a0522d66"` | [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L15-L15) |
| 6 | `["rgba(40, 42, 54, 75%)"]` | `"282a36"` | `"282a36bf"` | [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L18-L18) |
| 7 | `[0,0,0]` | `"000000"` | `"000000"` | [old](https://github.com/sindresorhus/rgb-hex/blob/19cb8cfd7b354808088d66f752d10f8ec6c8fa43/test.js#L5-L5) / [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L5-L5) |
| 8 | `["255 154 253"]` | `"ff9afd"` | `"ff9afd"` | [old](https://github.com/sindresorhus/rgb-hex/blob/19cb8cfd7b354808088d66f752d10f8ec6c8fa43/test.js#L7-L7) / [assertion](https://github.com/sindresorhus/rgb-hex/blob/c638bbd234778c17220d5d9b50e92402adaa2b8a/test.js#L7-L7) |

Restricted proposals · asNumber / trim / words

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 7 | 1 | gain | 3 | 4 | hit |
| closed | 1 | 7 | 1 | Q7 | 3 | 6 | hit |
| closed | 1 | 7 | 1 | text | 7 | 3 | hit |
| closed | 1 | 7 | 1 | Q1 | 3 | 4 | hit |
| closed | 1 | 7 | 1 | DS | 3 | 4 | hit |
| closed | 2 | 11 | None | gain | 3 | 5 | ambiguous |
| closed | 2 | 11 | None | Q7 | 8 | 4 | ambiguous |
| closed | 2 | 11 | None | text | 8 | 7 | ambiguous |
| closed | 2 | 11 | None | Q1 | 3 | 4 | ambiguous |
| closed | 2 | 11 | None | DS | 3 | 4 | ambiguous |
| old | 1 | 2 | None | gain | 3 | 7 | refuted |
| old | 1 | 2 | None | Q7 | 3 | 6 | refuted |
| old | 1 | 2 | None | text | 7 | 3 | refuted |
| old | 1 | 2 | None | Q1 | 3 | 7 | refuted |
| old | 1 | 2 | None | DS | 3 | 7 | refuted |
| old | 2 | 4 | None | gain | 7 | 3 | refuted |
| old | 2 | 4 | None | Q7 | 8 | 4 | refuted |
| old | 2 | 4 | None | text | 8 | 7 | ambiguous |
| old | 2 | 4 | None | Q1 | 3 | 7 | refuted |
| old | 2 | 4 | None | DS | 3 | 6 | refuted |

## round-to · main · feature

[Parent](https://github.com/sindresorhus/round-to/blob/2d22dfc78b72a0d31a02bd8d98bd4c02cdac2443/index.js) · [Later](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/index.js) · [Commit](https://github.com/sindresorhus/round-to/commit/a17638333adf2c3395c4252877bc78b2f9a634b9)

Rounding rule configuration is a feature. The locked default remains unchanged.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[39.425,2]` | `39.43` | `39.43` | [old](https://github.com/sindresorhus/round-to/blob/2d22dfc78b72a0d31a02bd8d98bd4c02cdac2443/test.js#L20-L20) / [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L20-L20) |
| 1 | `[-0.5,0,{}]` | `-1` | `-1` | [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L141-L141) |
| 2 | `[0.129,1]` | `0.1` | `0.1` | [old](https://github.com/sindresorhus/round-to/blob/2d22dfc78b72a0d31a02bd8d98bd4c02cdac2443/test.js#L7-L7) / [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L7-L7) |
| 3 | `[-5.2,0,{"roundingRule":"toNearestOrAwayFromZero"}]` | `-5` | `-5` | [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L101-L101) |
| 4 | `[1262.48,-2]` | `1300` | `1300` | [old](https://github.com/sindresorhus/round-to/blob/2d22dfc78b72a0d31a02bd8d98bd4c02cdac2443/test.js#L23-L23) / [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L23-L23) |
| 5 | `[-5.5,0,{"roundingRule":"toNearestOrAwayFromZero"}]` | `-6` | `-6` | [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L99-L99) |
| 6 | `[-4.5,0,{"roundingRule":"toNearestOrEven"}]` | `-5` | `-4` | [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L107-L107) |
| 7 | `[0.129,3]` | `0.129` | `0.129` | [old](https://github.com/sindresorhus/round-to/blob/2d22dfc78b72a0d31a02bd8d98bd4c02cdac2443/test.js#L5-L5) / [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L5-L5) |
| 8 | `[5.12,1]` | `5.1` | `5.1` | [old](https://github.com/sindresorhus/round-to/blob/2d22dfc78b72a0d31a02bd8d98bd4c02cdac2443/test.js#L17-L17) / [assertion](https://github.com/sindresorhus/round-to/blob/a17638333adf2c3395c4252877bc78b2f9a634b9/test.js#L17-L17) |

Restricted proposals · single / noPrecision / unsigned

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 4 | 1 | gain | 6 | 5 | hit |
| closed | 1 | 4 | 1 | Q7 | 3 | 5 | hit |
| closed | 1 | 4 | 1 | text | 3 | 5 | hit |
| closed | 1 | 4 | 1 | Q1 | 3 | 6 | hit |
| closed | 1 | 4 | 1 | DS | 3 | 4 | hit |
| closed | 2 | 4 | 0 | gain | 6 | 7 | hit |
| closed | 2 | 4 | 0 | Q7 | 3 | 5 | hit |
| closed | 2 | 4 | 0 | text | 7 | 8 | hit |
| closed | 2 | 4 | 0 | Q1 | 7 | 8 | hit |
| closed | 2 | 4 | 0 | DS | 3 | 4 | hit |
| old | 1 | 2 | 1 | gain | 6 | 5 | refuted |
| old | 1 | 2 | 1 | Q7 | 3 | 5 | hit |
| old | 1 | 2 | 1 | text | 3 | 5 | hit |
| old | 1 | 2 | 1 | Q1 | 3 | 6 | refuted |
| old | 1 | 2 | 1 | DS | 3 | 5 | hit |
| old | 2 | 2 | 0 | gain | 6 | 7 | refuted |
| old | 2 | 2 | 0 | Q7 | 3 | 5 | hit |
| old | 2 | 2 | 0 | text | 7 | 8 | hit |
| old | 2 | 2 | 0 | Q1 | 7 | 3 | hit |
| old | 2 | 2 | 0 | DS | 3 | 5 | hit |

## pluralize-fr · main · repair

[Parent](https://github.com/swestrich/pluralize-fr/blob/4a91077e5d93adc8a7abecfd5d62ce315496d85d/index.js) · [Later](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/index.js) · [Commit](https://github.com/swestrich/pluralize-fr/commit/46d0af8807627e492bc81b8816fac03dbcba05a1)

The change specifically corrects multiple plural forms. This is upstream policy, not a language standard.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["hero","heroes",5]` | `"heroes"` | `"heroes"` | [old](https://github.com/swestrich/pluralize-fr/blob/4a91077e5d93adc8a7abecfd5d62ce315496d85d/test.js#L13-L13) / [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L15-L15) |
| 1 | `["spiral",5]` | `"spirals"` | `"spiraux"` | [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L14-L14) |
| 2 | `["chou",5]` | `"choux"` | `"choux"` | [old](https://github.com/swestrich/pluralize-fr/blob/4a91077e5d93adc8a7abecfd5d62ce315496d85d/test.js#L10-L10) / [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L10-L10) |
| 3 | `["test",5]` | `"tests"` | `"tests"` | [old](https://github.com/swestrich/pluralize-fr/blob/4a91077e5d93adc8a7abecfd5d62ce315496d85d/test.js#L9-L9) / [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L9-L9) |
| 4 | `["ananas",5]` | `"ananas"` | `"ananas"` | [old](https://github.com/swestrich/pluralize-fr/blob/4a91077e5d93adc8a7abecfd5d62ce315496d85d/test.js#L12-L12) / [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L12-L12) |
| 5 | `["poireau",5]` | `"poireaux"` | `"poireaux"` | [old](https://github.com/swestrich/pluralize-fr/blob/4a91077e5d93adc8a7abecfd5d62ce315496d85d/test.js#L11-L11) / [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L11-L11) |
| 6 | `["cheval",5]` | `"chevals"` | `"chevaux"` | [assertion](https://github.com/swestrich/pluralize-fr/blob/46d0af8807627e492bc81b8816fac03dbcba05a1/test.js#L13-L13) |

Restricted proposals · noPrecision / asNumber / single

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 3 | 1 | gain | 6 | 5 | hit |
| closed | 1 | 3 | 1 | Q7 | 3 | 4 | ambiguous |
| closed | 1 | 3 | 1 | text | 3 | 4 | ambiguous |
| closed | 1 | 3 | 1 | Q1 | 3 | 4 | ambiguous |
| closed | 1 | 3 | 1 | DS | 5 | 3 | ambiguous |
| closed | 2 | 3 | 1 | gain | 6 | 5 | hit |
| closed | 2 | 3 | 1 | Q7 | 3 | 4 | hit |
| closed | 2 | 3 | 1 | text | 3 | 6 | hit |
| closed | 2 | 3 | 1 | Q1 | 6 | 3 | hit |
| closed | 2 | 3 | 1 | DS | 3 | 4 | hit |
| old | 1 | 2 | None | gain | 6 | 5 | refuted |
| old | 1 | 2 | None | Q7 | 3 | 4 | wrong |
| old | 1 | 2 | None | text | 3 | 4 | wrong |
| old | 1 | 2 | None | Q1 | 3 | 4 | wrong |
| old | 1 | 2 | None | DS | 3 | 4 | wrong |
| old | 2 | 2 | 1 | gain | 6 | 5 | refuted |
| old | 2 | 2 | 1 | Q7 | 3 | 4 | hit |
| old | 2 | 2 | 1 | text | 3 | 6 | refuted |
| old | 2 | 2 | 1 | Q1 | 3 | 4 | hit |
| old | 2 | 2 | 1 | DS | 6 | 4 | refuted |

## es-toolkit · main · repair

[Parent](https://github.com/toss/es-toolkit/blob/c6e9b7c5f44d6584a15b693169772e709b123bfa/src/math/round.ts) · [Later](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.ts) · [Commit](https://github.com/toss/es-toolkit/commit/3fa33c95a942b9837f8940487a4ce0055015b09b)

The change targets decimal rounding. This exact call agrees across revisions.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `[-1.2345,2]` | `-1.23` | `-1.23` | [old](https://github.com/toss/es-toolkit/blob/c6e9b7c5f44d6584a15b693169772e709b123bfa/src/math/round.spec.ts#L16-L16) / [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L16-L16) |
| 1 | `[-1.015,2]` | `-1.01` | `-1.01` | [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L65-L65) |
| 2 | `[-1.2365,2]` | `-1.24` | `-1.24` | [old](https://github.com/toss/es-toolkit/blob/c6e9b7c5f44d6584a15b693169772e709b123bfa/src/math/round.spec.ts#L17-L17) / [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L17-L17) |
| 3 | `[8.88888,5]` | `8.88888` | `8.88888` | [old](https://github.com/toss/es-toolkit/blob/c6e9b7c5f44d6584a15b693169772e709b123bfa/src/math/round.spec.ts#L52-L52) / [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L52-L52) |
| 4 | `[1.5,400]` | — | `1.5` | [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L77-L77) |
| 5 | `[-1.123456789,5]` | `-1.12346` | `-1.12346` | [old](https://github.com/toss/es-toolkit/blob/c6e9b7c5f44d6584a15b693169772e709b123bfa/src/math/round.spec.ts#L34-L34) / [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L34-L34) |
| 6 | `[1.2365,2]` | `1.24` | `1.24` | [old](https://github.com/toss/es-toolkit/blob/c6e9b7c5f44d6584a15b693169772e709b123bfa/src/math/round.spec.ts#L15-L15) / [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L15-L15) |
| 7 | `[1.555,2]` | `1.56` | `1.56` | [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L58-L58) |
| 8 | `[1.0049999999999997,2]` | `1` | `1` | [assertion](https://github.com/toss/es-toolkit/blob/3fa33c95a942b9837f8940487a4ce0055015b09b/src/math/round.spec.ts#L70-L70) |

Restricted proposals · noPrecision / single / integer

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 3 | 0 | gain | 4 | 5 | hit |
| closed | 1 | 3 | 0 | Q7 | 8 | 6 | hit |
| closed | 1 | 3 | 0 | text | 8 | 6 | hit |
| closed | 1 | 3 | 0 | Q1 | 8 | 5 | hit |
| closed | 1 | 3 | 0 | DS | 3 | 4 | hit |
| closed | 2 | 3 | 0 | gain | 4 | 5 | hit |
| closed | 2 | 3 | 0 | Q7 | 6 | 7 | hit |
| closed | 2 | 3 | 0 | text | 6 | 8 | hit |
| closed | 2 | 3 | 0 | Q1 | 6 | 8 | hit |
| closed | 2 | 3 | 0 | DS | 3 | 4 | hit |
| old | 1 | 1 | 0 | gain | 5 | 7 | hit |
| old | 1 | 1 | 0 | Q7 | 8 | 6 | hit |
| old | 1 | 1 | 0 | text | 8 | 6 | hit |
| old | 1 | 1 | 0 | Q1 | 8 | 5 | hit |
| old | 1 | 1 | 0 | DS | 3 | 4 | refuted |
| old | 2 | 1 | 0 | gain | 5 | 6 | hit |
| old | 2 | 1 | 0 | Q7 | 6 | 7 | hit |
| old | 2 | 1 | 0 | text | 6 | 8 | hit |
| old | 2 | 1 | 0 | Q1 | 6 | 8 | hit |
| old | 2 | 1 | 0 | DS | 3 | 4 | refuted |

## trim-trailing-lines · confirmation · feature

[Parent](https://github.com/wooorm/trim-trailing-lines/blob/8a42ce86e99aeded27e3c91879d9674ce1687ad4/index.js) · [Later](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/index.js) · [Commit](https://github.com/wooorm/trim-trailing-lines/commit/b6c2331fc4d501c1cb38dafd7796260970e5bc0b)

Adds CR and CRLF support.

| ID | Arguments | Earlier | Later | Source |
| --- | --- | --- | --- | --- |
| 0 | `["foo\nbar\n"]` | `"foo\nbar"` | `"foo\nbar"` | [old](https://github.com/wooorm/trim-trailing-lines/blob/8a42ce86e99aeded27e3c91879d9674ce1687ad4/test.js#L10-L10) / [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L10-L10) |
| 1 | `["a\r"]` | `"a\r"` | `"a"` | [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L14-L14) |
| 2 | `[true]` | `"true"` | `"true"` | [old](https://github.com/wooorm/trim-trailing-lines/blob/8a42ce86e99aeded27e3c91879d9674ce1687ad4/test.js#L6-L6) / [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L6-L6) |
| 3 | `["a\r\n"]` | `"a\r"` | `"a"` | [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L15-L15) |
| 4 | `["a\n"]` | `"a"` | `"a"` | [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L13-L13) |
| 5 | `["foo\nbar\n\n"]` | `"foo\nbar"` | `"foo\nbar"` | [old](https://github.com/wooorm/trim-trailing-lines/blob/8a42ce86e99aeded27e3c91879d9674ce1687ad4/test.js#L11-L11) / [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L11-L11) |
| 6 | `["foo\nbar"]` | `"foo\nbar"` | `"foo\nbar"` | [old](https://github.com/wooorm/trim-trailing-lines/blob/8a42ce86e99aeded27e3c91879d9674ce1687ad4/test.js#L9-L9) / [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L9-L9) |
| 7 | `["foo"]` | `"foo"` | `"foo"` | [old](https://github.com/wooorm/trim-trailing-lines/blob/8a42ce86e99aeded27e3c91879d9674ce1687ad4/test.js#L8-L8) / [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L8-L8) |
| 8 | `["\r\r\n\n"]` | `"\r\r"` | `""` | [assertion](https://github.com/wooorm/trim-trailing-lines/blob/b6c2331fc4d501c1cb38dafd7796260970e5bc0b/test.js#L16-L16) |

Restricted proposals · trim / single / defaultOptions

| Bank | Target | Rows | Minimum | Selector | First | Second | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| closed | 1 | 6 | 1 | gain | 3 | 8 | hit |
| closed | 1 | 6 | 1 | Q7 | 3 | 8 | hit |
| closed | 1 | 6 | 1 | text | 3 | 8 | hit |
| closed | 1 | 6 | 1 | Q1 | 3 | 4 | hit |
| closed | 1 | 6 | 1 | DS | 3 | 5 | hit |
| closed | 2 | 6 | 0 | gain | 8 | 3 | hit |
| closed | 2 | 6 | 0 | Q7 | 3 | 5 | hit |
| closed | 2 | 6 | 0 | text | 5 | 8 | hit |
| closed | 2 | 6 | 0 | Q1 | 3 | 4 | hit |
| closed | 2 | 6 | 0 | DS | 3 | 4 | hit |
| old | 1 | 3 | 1 | gain | 8 | 3 | hit |
| old | 1 | 3 | 1 | Q7 | 3 | 4 | hit |
| old | 1 | 3 | 1 | text | 3 | 8 | hit |
| old | 1 | 3 | 1 | Q1 | 3 | 4 | hit |
| old | 1 | 3 | 1 | DS | 3 | 4 | hit |
| old | 2 | 3 | 0 | gain | 8 | 6 | hit |
| old | 2 | 3 | 0 | Q7 | 3 | 4 | hit |
| old | 2 | 3 | 0 | text | 5 | 8 | hit |
| old | 2 | 3 | 0 | Q1 | 3 | 4 | hit |
| old | 2 | 3 | 0 | DS | 6 | 7 | hit |
