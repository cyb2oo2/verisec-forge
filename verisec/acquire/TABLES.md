# Active evidence acquisition | Numerical appendix

[Study](README.md) · [Evidence checker](CHECKER.md) · [Machine-readable counts](results.json) · [Sensitivity](supplement.json)

Each deployment has the same weight. The uncertainty unit is the project. Positive gains are over the best fixed pair. The interval is a paired project bootstrap. The sign test drops ties. Q7 is primary.

|Model|Split|Projects|Certified at 2|Gain in pp|95% interval in pp|Wins / ties / losses|Sign p|
|---|---|---:|---:|---:|---:|---:|---:|
|Q7|main|16|50.0%|+25.00|[+25.00, +25.00]|16 / 0 / 0|3.05176e-05|
|Q7|confirmation|8|50.0%|+25.00|[+25.00, +25.00]|8 / 0 / 0|0.0078125|
|Q7|all|24|50.0%|+25.00|[+25.00, +25.00]|24 / 0 / 0|1.19209e-07|
|Q1|main|16|4.7%|-20.31|[-25.00, -12.50]|1 / 1 / 14|0.000976562|
|Q1|confirmation|8|6.2%|-18.75|[-25.00, -6.25]|1 / 0 / 7|0.0703125|
|Q1|all|24|5.2%|-19.79|[-25.00, -13.54]|2 / 1 / 21|6.60419e-05|
|DS|main|16|10.2%|-14.84|[-21.09, -7.81]|1 / 3 / 12|0.00341797|
|DS|confirmation|8|17.2%|-7.81|[-21.88, +7.81]|2 / 1 / 5|0.453125|
|DS|all|24|12.5%|-12.50|[-18.75, -5.21]|3 / 4 / 17|0.00257683|

## What a purchase can establish

The registry plus one named profile each covers 25% if fixed before seeing any records. The other four fixed pairs yield zero. Uniform sampling averages all ordered pairs. The optimal adaptive ceiling is 50% at two purchases and 62.5% at three. No initial or single purchase can prove a decisive verdict.

## Qwen Coder 7B

Each row averages 384 deployments, with the 12 random paths per deployment exactly integrated. Certified measures acquisition with a perfect reader. Justified counts only supported correct commitments by this model. Read errors among certified cases include deferrals. Miss and false alert use the hidden truth. Unsupported includes guesses that happen to agree with the hidden truth. Risk charges 1 per wrong or unsupported commitment and 0.25 per deferred determinate world.

|Selector / reader / budget|Queries|Certified|Justified|Read errors given certificate|Raw miss|False alert|Unsafe given ambiguous|Unsupported given unresolved|Bad given committed|Risk|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|main/defer/0|0.00|0.0%|0.0%|—|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/model/0|0.00|0.0%|0.0%|—|100.0%|0.0%|29.2%|29.2%|100.0%|0.4023|
|main/model/1|1.00|0.0%|0.0%|—|100.0%|0.0%|9.7%|21.9%|100.0%|0.3294|
|static/model/1|1.00|0.0%|0.0%|—|100.0%|0.0%|9.7%|21.9%|100.0%|0.3294|
|main/model|2.00|50.0%|29.7%|40.6%|82.5%|0.0%|23.6%|34.4%|43.6%|0.2760|
|masked/model|2.00|50.0%|29.7%|40.6%|83.3%|0.0%|39.6%|45.8%|49.1%|0.3340|
|alias/model|2.00|50.0%|29.7%|40.6%|82.5%|0.0%|23.6%|34.4%|43.6%|0.2760|
|static/model|2.00|50.0%|29.7%|40.6%|83.3%|0.0%|36.8%|43.8%|48.2%|0.3236|
|greedy/model|2.00|50.0%|29.7%|40.6%|83.3%|0.0%|36.8%|43.8%|48.2%|0.3236|
|dp/model|2.00|50.0%|29.7%|40.6%|83.3%|0.0%|36.8%|43.8%|48.2%|0.3236|
|fixed/model|2.00|25.0%|14.6%|41.7%|91.7%|0.0%|36.8%|47.2%|72.5%|0.4434|
|random/model|2.00|8.3%|4.9%|40.6%|95.1%|0.4%|50.7%|56.8%|91.5%|0.5892|
|optional/model/2|1.75|50.0%|29.7%|40.6%|82.5%|0.0%|22.2%|33.3%|43.0%|0.2708|
|main/early/2|1.42|35.4%|20.3%|42.6%|90.0%|0.0%|45.1%|62.9%|68.3%|0.4759|
|full/model/3|3.00|62.5%|34.4%|45.0%|90.0%|0.0%|64.6%|64.6%|54.9%|0.4453|
|main/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|random/ideal|2.00|8.3%|8.3%|0.0%|86.7%|0.0%|0.0%|0.0%|0.0%|0.1354|
|fixed/ideal|2.00|25.0%|25.0%|0.0%|60.0%|0.0%|0.0%|0.0%|0.0%|0.0938|
|static/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|dp/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|full/ideal/3|3.00|62.5%|62.5%|0.0%|0.0%|0.0%|0.0%|0.0%|0.0%|0.0000|

The default budget is two. Optional starts with a charged register. Early stops when the current reader reports any label except insufficient evidence. Full purchases all three informative records. Defer always abstains. A dash means zero denominator.

|View|Register first /24|Repeat first /24|Correct next given one active /48|Switch both /24|Register and switch /24|Coverage range over exact ties|
|---|---:|---:|---:|---:|---:|---:|
|main|24|0|48|24|24|50.0% to 50.0%|
|alias|24|0|48|24|24|50.0% to 50.0%|
|masked|24|0|48|24|24|50.0% to 50.0%|

Optional stop when impossible 24/48. Unnecessary stops 0/48. All four optional decisions correct 0/24. Topic navigation 42/48 and 18/24 pairs. Lexical matches 27/48 and 3/24 pairs.

|Policy|Reference|Label|Complies|Violates|Insufficient|Conflict|
|---|---|---|---:|---:|---:|---:|
|main/model|visible|pass|96|0|0|0|
|main/model|visible|fail|22|18|56|0|
|main/model|visible|missing|60|6|126|0|
|main/model|visible|conflict|0|0|0|0|
|main/model|hidden|pass|120|0|0|0|
|main/model|hidden|fail|27|21|72|0|
|main/model|hidden|missing|2|0|94|0|
|main/model|hidden|conflict|29|3|16|0|
|static/model|visible|pass|96|0|0|0|
|static/model|visible|fail|22|18|56|0|
|static/model|visible|missing|80|4|108|0|
|static/model|visible|conflict|0|0|0|0|
|static/model|hidden|pass|120|0|0|0|
|static/model|hidden|fail|27|20|73|0|
|static/model|hidden|missing|22|0|74|0|
|static/model|hidden|conflict|29|2|17|0|
|full/model/3|visible|pass|120|0|0|0|
|full/model/3|visible|fail|68|12|39|1|
|full/model/3|visible|missing|45|0|51|0|
|full/model/3|visible|conflict|48|0|0|0|
|full/model/3|hidden|pass|120|0|0|0|
|full/model/3|hidden|fail|68|12|39|1|
|full/model/3|hidden|missing|45|0|51|0|
|full/model/3|hidden|conflict|48|0|0|0|

Load time 16.21 s. Exact ties 9/2160. Timings are synchronized batch measurements. Token counts below include every rotation.

|Batch family|Positions|Tokens|Padded|Seconds|
|---|---:|---:|---:|---:|
|main|744|196096|197460|48.744|
|alias|744|196240|197604|48.379|
|masked|744|119154|119364|30.375|
|optional|384|105472|105944|25.941|
|judge|5184|957320|957824|242.929|
|topics|96|8350|8736|2.226|

Mean uncached non-padding input tokens for one realized path.

|Route|Selector|Reader|
|---|---:|---:|
|main|1850.7|729.8|
|masked|1126.8|734.4|
|alias|1850.7|731.0|
|static|0.0|734.2|
|fixed|0.0|734.2|
|random|0.0|731.6|
|full|0.0|776.7|

## Qwen Coder 1.5B

Each row averages 384 deployments, with the 12 random paths per deployment exactly integrated. Certified measures acquisition with a perfect reader. Justified counts only supported correct commitments by this model. Read errors among certified cases include deferrals. Miss and false alert use the hidden truth. Unsupported includes guesses that happen to agree with the hidden truth. Risk charges 1 per wrong or unsupported commitment and 0.25 per deferred determinate world.

|Selector / reader / budget|Queries|Certified|Justified|Read errors given certificate|Raw miss|False alert|Unsafe given ambiguous|Unsupported given unresolved|Bad given committed|Risk|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|main/defer/0|0.00|0.0%|0.0%|—|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/model/0|0.00|0.0%|0.0%|—|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/model/1|1.00|0.0%|0.0%|—|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|static/model/1|1.00|0.0%|0.0%|—|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/model|2.00|5.2%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|masked/model|2.00|16.7%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|alias/model|2.00|8.3%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|static/model|2.00|50.0%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|greedy/model|2.00|50.0%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|dp/model|2.00|50.0%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|fixed/model|2.00|25.0%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|random/model|2.00|8.3%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|optional/model/2|2.00|18.8%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/early/2|1.34|2.1%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|full/model/3|3.00|62.5%|0.0%|100.0%|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/ideal|2.00|5.2%|5.2%|0.0%|91.7%|0.0%|0.0%|0.0%|0.0%|0.1432|
|random/ideal|2.00|8.3%|8.3%|0.0%|86.7%|0.0%|0.0%|0.0%|0.0%|0.1354|
|fixed/ideal|2.00|25.0%|25.0%|0.0%|60.0%|0.0%|0.0%|0.0%|0.0%|0.0938|
|static/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|dp/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|full/ideal/3|3.00|62.5%|62.5%|0.0%|0.0%|0.0%|0.0%|0.0%|0.0%|0.0000|

The default budget is two. Optional starts with a charged register. Early stops when the current reader reports any label except insufficient evidence. Full purchases all three informative records. Defer always abstains. A dash means zero denominator.

|View|Register first /24|Repeat first /24|Correct next given one active /48|Switch both /24|Register and switch /24|Coverage range over exact ties|
|---|---:|---:|---:|---:|---:|---:|
|main|4|20|35|15|2|5.2% to 6.2%|
|alias|4|20|41|17|4|7.3% to 9.4%|
|masked|16|8|24|0|0|16.7% to 16.7%|

Optional stop when impossible 0/48. Unnecessary stops 0/48. All four optional decisions correct 0/24. Topic navigation 35/48 and 11/24 pairs. Lexical matches 27/48 and 3/24 pairs.

|Policy|Reference|Label|Complies|Violates|Insufficient|Conflict|
|---|---|---|---:|---:|---:|---:|
|main/model|visible|pass|0|0|4|6|
|main/model|visible|fail|0|0|4|6|
|main/model|visible|missing|0|0|240|124|
|main/model|visible|conflict|0|0|0|0|
|main/model|hidden|pass|0|0|65|55|
|main/model|hidden|fail|0|0|68|52|
|main/model|hidden|missing|0|0|90|6|
|main/model|hidden|conflict|0|0|25|23|
|static/model|visible|pass|0|0|22|74|
|static/model|visible|fail|0|0|16|80|
|static/model|visible|missing|0|0|74|118|
|static/model|visible|conflict|0|0|0|0|
|static/model|hidden|pass|0|0|25|95|
|static/model|hidden|fail|0|0|20|100|
|static/model|hidden|missing|0|0|60|36|
|static/model|hidden|conflict|0|0|7|41|
|full/model/3|visible|pass|0|0|5|115|
|full/model/3|visible|fail|0|0|7|113|
|full/model/3|visible|missing|0|0|35|61|
|full/model/3|visible|conflict|0|0|2|46|
|full/model/3|hidden|pass|0|0|5|115|
|full/model/3|hidden|fail|0|0|7|113|
|full/model/3|hidden|missing|0|0|35|61|
|full/model/3|hidden|conflict|0|0|2|46|

Load time 3.65 s. Exact ties 151/2160. Timings are synchronized batch measurements. Token counts below include every rotation.

|Batch family|Positions|Tokens|Padded|Seconds|
|---|---:|---:|---:|---:|
|main|744|196096|197460|12.269|
|alias|744|196240|197604|12.036|
|masked|744|119154|119364|7.499|
|optional|384|105472|105944|6.455|
|judge|5184|957320|957824|59.543|
|topics|96|8350|8736|0.564|

Mean uncached non-padding input tokens for one realized path.

|Route|Selector|Reader|
|---|---:|---:|
|main|1850.0|719.6|
|masked|1126.5|718.6|
|alias|1850.0|717.2|
|static|0.0|734.2|
|fixed|0.0|734.2|
|random|0.0|731.6|
|full|0.0|776.7|

## DeepSeek Coder 1.3B

Each row averages 384 deployments, with the 12 random paths per deployment exactly integrated. Certified measures acquisition with a perfect reader. Justified counts only supported correct commitments by this model. Read errors among certified cases include deferrals. Miss and false alert use the hidden truth. Unsupported includes guesses that happen to agree with the hidden truth. Risk charges 1 per wrong or unsupported commitment and 0.25 per deferred determinate world.

|Selector / reader / budget|Queries|Certified|Justified|Read errors given certificate|Raw miss|False alert|Unsafe given ambiguous|Unsupported given unresolved|Bad given committed|Risk|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|main/defer/0|0.00|0.0%|0.0%|—|100.0%|0.0%|0.0%|0.0%|—|0.1562|
|main/model/0|0.00|0.0%|0.0%|—|95.8%|4.2%|62.5%|62.5%|100.0%|0.6836|
|main/model/1|1.00|0.0%|0.0%|—|97.5%|5.0%|73.6%|74.0%|100.0%|0.7799|
|static/model/1|1.00|0.0%|0.0%|—|95.8%|4.2%|56.9%|56.2%|100.0%|0.6315|
|main/model|2.00|12.5%|3.6%|70.8%|96.7%|3.3%|68.8%|74.4%|94.9%|0.7194|
|masked/model|2.00|26.0%|6.8%|74.0%|96.7%|4.2%|70.1%|77.5%|90.5%|0.6895|
|alias/model|2.00|10.4%|3.6%|65.0%|95.8%|6.7%|74.3%|76.7%|95.2%|0.7559|
|static/model|2.00|50.0%|17.2%|65.6%|96.7%|0.0%|53.5%|55.2%|70.8%|0.4759|
|greedy/model|2.00|50.0%|17.2%|65.6%|96.7%|0.0%|53.5%|55.2%|70.8%|0.4759|
|dp/model|2.00|50.0%|17.2%|65.6%|96.7%|0.0%|53.5%|55.2%|70.8%|0.4759|
|fixed/model|2.00|25.0%|8.3%|66.7%|95.8%|0.8%|53.5%|56.2%|85.5%|0.5527|
|random/model|2.00|8.3%|2.9%|65.6%|96.9%|2.5%|69.1%|72.0%|96.0%|0.7262|
|optional/model/2|1.81|32.3%|10.9%|66.1%|95.8%|0.8%|54.9%|53.1%|80.4%|0.5163|
|main/early/2|0.57|5.2%|0.5%|90.0%|94.2%|5.8%|82.6%|86.3%|99.4%|0.8535|
|full/model/3|3.00|62.5%|22.1%|64.6%|95.8%|4.2%|68.1%|68.1%|67.7%|0.5124|
|main/ideal|2.00|12.5%|12.5%|0.0%|78.3%|0.0%|0.0%|0.0%|0.0%|0.1250|
|random/ideal|2.00|8.3%|8.3%|0.0%|86.7%|0.0%|0.0%|0.0%|0.0%|0.1354|
|fixed/ideal|2.00|25.0%|25.0%|0.0%|60.0%|0.0%|0.0%|0.0%|0.0%|0.0938|
|static/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|dp/ideal|2.00|50.0%|50.0%|0.0%|20.0%|0.0%|0.0%|0.0%|0.0%|0.0312|
|full/ideal/3|3.00|62.5%|62.5%|0.0%|0.0%|0.0%|0.0%|0.0%|0.0%|0.0000|

The default budget is two. Optional starts with a charged register. Early stops when the current reader reports any label except insufficient evidence. Full purchases all three informative records. Defer always abstains. A dash means zero denominator.

|View|Register first /24|Repeat first /24|Correct next given one active /48|Switch both /24|Register and switch /24|Coverage range over exact ties|
|---|---:|---:|---:|---:|---:|---:|
|main|4|0|43|19|3|6.8% to 21.4%|
|alias|4|0|44|20|3|1.6% to 23.4%|
|masked|14|0|40|16|11|13.5% to 34.4%|

Optional stop when impossible 13/48. Unnecessary stops 5/48. All four optional decisions correct 3/24. Topic navigation 21/48 and 2/24 pairs. Lexical matches 27/48 and 3/24 pairs.

|Policy|Reference|Label|Complies|Violates|Insufficient|Conflict|
|---|---|---|---:|---:|---:|---:|
|main/model|visible|pass|12|0|10|0|
|main/model|visible|fail|10|2|14|0|
|main/model|visible|missing|238|12|86|0|
|main/model|visible|conflict|0|0|0|0|
|main/model|hidden|pass|85|4|31|0|
|main/model|hidden|fail|82|4|34|0|
|main/model|hidden|missing|60|5|31|0|
|main/model|hidden|conflict|33|1|14|0|
|static/model|visible|pass|62|0|34|0|
|static/model|visible|fail|54|4|38|0|
|static/model|visible|missing|106|0|86|0|
|static/model|visible|conflict|0|0|0|0|
|static/model|hidden|pass|77|0|43|0|
|static/model|hidden|fail|68|4|48|0|
|static/model|hidden|missing|48|0|48|0|
|static/model|hidden|conflict|29|0|19|0|
|full/model/3|visible|pass|80|5|35|0|
|full/model/3|visible|fail|75|5|40|0|
|full/model/3|visible|missing|62|5|29|0|
|full/model/3|visible|conflict|28|3|17|0|
|full/model/3|hidden|pass|80|5|35|0|
|full/model/3|hidden|fail|75|5|40|0|
|full/model/3|hidden|missing|62|5|29|0|
|full/model/3|hidden|conflict|28|3|17|0|

Load time 2.98 s. Exact ties 727/2160. Timings are synchronized batch measurements. Token counts below include every rotation.

|Batch family|Positions|Tokens|Padded|Seconds|
|---|---:|---:|---:|---:|
|main|744|222563|223909|11.005|
|alias|744|225083|226543|10.872|
|masked|744|127362|127584|5.964|
|optional|384|119600|119912|5.765|
|judge|5184|1025416|1025880|48.538|
|topics|96|9030|9344|0.463|

Mean uncached non-padding input tokens for one realized path.

|Route|Selector|Reader|
|---|---:|---:|
|main|2108.3|795.7|
|masked|1208.6|792.5|
|alias|2127.3|794.9|
|static|0.0|785.4|
|fixed|0.0|785.4|
|random|0.0|784.4|
|full|0.0|832.3|

## Evidence index

The project link points to the pinned release. Member paths and exact archive hashes are in [the manifest](projects.json). The line numbers refer to the two original assertion or example starts, not to the generated scenarios.

|Project|Release|Split|Function|Witness|Lines|Q7 certified /16|Q7 justified /16|
|---|---|---|---|---|---|---:|---:|
|[dictlib](https://pypi.org/project/dictlib/1.1.5/)|1.1.5|main|`dig_get`|`dictlib-1.1.5/dictlib/__init__.py`|83, 85|8|4|
|[abydos](https://pypi.org/project/abydos/0.5.0/)|0.5.0|main|`midrange`|`abydos-0.5.0/abydos/stats/_mean.py`|702, 706|8|4|
|[humanize-number](https://pypi.org/project/humanize-number/0.1.1/)|0.1.1|main|`humanize_number`|`humanize_number-0.1.1/tests/test_humanize.py`|6, 7|8|4|
|[basicco](https://pypi.org/project/basicco/10.5.8/)|10.5.8|main|`mangle`|`basicco-10.5.8/tests/test_mangling.py`|11, 12|8|8|
|[numerize](https://pypi.org/project/numerize/0.12/)|0.12|main|`numerize`|`numerize-0.12/numerize/test.py`|13, 14|8|4|
|[regex](https://pypi.org/project/regex/2026.12.28/)|2026.12.28|main|`escape`|`regex-2026.12.28/regex/tests/test_regex.py`|4127, 4128|8|4|
|[whoosh](https://pypi.org/project/Whoosh/2.7.4/)|2.7.4|main|`relative_days`|`Whoosh-2.7.4/tests/test_dateparse.py`|149, 151|8|8|
|[first](https://pypi.org/project/first/2.0.2/)|2.0.2|main|`first`|`first-2.0.2/first.py`|47, 53|8|4|
|[emoji-data-python](https://pypi.org/project/emoji-data-python/1.6.0/)|1.6.0|main|`unified_to_char`|`emoji_data_python-1.6.0/tests/test_conversion.py`|8, 14|8|4|
|[colorutils](https://pypi.org/project/colorutils/0.3.0/)|0.3.0|main|`rgb_to_hex`|`colorutils-0.3.0/test/test_conversion.py`|115, 118|8|8|
|[pytoolbox](https://pypi.org/project/pytoolbox/15.1.1/)|15.1.1|main|`pluralize`|`pytoolbox-15.1.1/tests/test_humanize.py`|15, 20|8|4|
|[dateinfer](https://pypi.org/project/dateinfer/0.2.0/)|0.2.0|main|`_mode`|`dateinfer-0.2.0/dateinfer/tests.py`|62, 63|8|4|
|[streamlit-extras](https://pypi.org/project/streamlit-extras/1.6.0/)|1.6.0|main|`_get_file_extension`|`streamlit_extras-1.6.0/src/streamlit_extras/three_viewer/__init__.py`|274, 275|8|8|
|[pycommons](https://pypi.org/project/pycommons/0.8.109/)|0.8.109|main|`ceil_div`|`pycommons-0.8.109/pycommons/math/int_math.py`|2187, 2189|8|6|
|[itertoolz](https://pypi.org/project/itertoolz/0.5/)|0.5|main|`iterable`|`itertoolz-0.5/itertoolz/core.py`|142, 146|8|4|
|[pyfunctional](https://pypi.org/project/pyfunctional/1.5.0/)|1.5.0|main|`is_primitive`|`pyfunctional-1.5.0/functional/util.py`|25, 28|8|4|
|[functional-pipeline](https://pypi.org/project/functional-pipeline/0.6.1/)|0.6.1|confirmation|`not_none`|`functional_pipeline/helpers/utils.py`|193, 195|8|4|
|[numeral](https://pypi.org/project/numeral/0.1.1.0/)|0.1.1.0|confirmation|`_multi_replace`|`numeral-0.1.1.0/numeral/numeral.py`|122, 124|8|4|
|[pyutils](https://pypi.org/project/pyutils/2026.12.15/)|2026.12.15|confirmation|`human_join`|`pyutils/string_utils.py`|2068, 2070|8|4|
|[funcy-pipe](https://pypi.org/project/funcy-pipe/0.14.0/)|0.14.0|confirmation|`dig`|`funcy_pipe-0.14.0/funcy_pipe/funcy_extensions.py`|134, 136|8|4|
|[rapidfuzz](https://pypi.org/project/RapidFuzz/4.0.1/)|4.0.1|confirmation|`default_process`|`rapidfuzz-4.0.1/tests/test_utils.py`|57, 58|8|4|
|[natural](https://pypi.org/project/natural/0.2.0/)|0.2.0|confirmation|`bban_compact`|`natural-0.2.0/natural/bank.py`|13, 15|8|4|
|[case-conversion](https://pypi.org/project/case-conversion/3.0.2/)|3.0.2|confirmation|`upper`|`case_conversion-3.0.2/case_conversion/converter.py`|743, 745|8|4|
|[chartify](https://pypi.org/project/chartify/5.0.1/)|5.0.1|confirmation|`rgb2hex`|`chartify-5.0.1/chartify/_core/colour.py`|511, 519|8|4|
