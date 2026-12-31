# All source pins and interventions

[Protocol](PROTOCOL.md) · [Results](TABLES.md) · [Rebuild](REPRODUCE.md)

Each implementation belongs to the linked upstream author. The bounded problem specifications, intervention selection, prompt transformations and analysis are verisec contributions. No reported defect. Append either tail to either prefix. The two prefixes reach the two settings in the listed order. The returns correspond to those settings. The original variable name precedes its normalized alias.

## A · loot · 00c55c9cbf744d8

[qiyuangong/leetcode](https://github.com/qiyuangong/leetcode/blob/a6f3b711afecd57ba6fdced8554af3f9f87cbaac/python/198_House_Robber.py#L30) · `rob` at line 30

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 117a0afd1e9622 | `currMax` → `j` | [[0, 3, 4], [1, 3, 4]] | [4, 5] | [1, 4] | [8, 9] | [4, 1] | [7, 7] |
| 2d05e74a260e67 | `currMax` → `s` | [[0, 0, 1], [0, 0, 2]] | [1, 2] | [0, 3] | [4, 5] | [3, 0] | [3, 3] |

## A · product · 3f31d8dc348901f

[PrivateVictory/Leetcode](https://github.com/PrivateVictory/Leetcode/blob/b58cfbd44a9ad57e080ebeee8ee43df023c2561a/src/klc/DP/maxProductSubArray.py#L10) · `maxProduct` at line 10

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| e288002f38ff96 | `big` → `z` | [[3, 0, -1], [3, -1, -1]] | [0, 3] | [3, -2] | [6, 9] | [-2, 3] | [6, 6] |
| 5c5c38dfd20cc8 | `big` → `k` | [[3, -2, 0], [3, 0, 2]] | [0, 2] | [2, 0] | [3, 4] | [0, 2] | [3, 3] |

## B · product · 6b42ada954a155a

[PrabalJay/LeetCode-Solutions](https://github.com/PrabalJay/LeetCode-Solutions/blob/a2bc91479284faf39bb9f78e91b83d8c76ad9de9/0152-maximum-product-subarray/0152-maximum-product-subarray.py#L2) · `maxProduct` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 082795c5d76cf7 | `curr_max` → `n` | [[3, 0, 0], [3, 0, 2]] | [0, 2] | [3, -2] | [3, 6] | [-2, 3] | [3, 3] |
| 18a27265367b90 | `curr_max` → `n` | [[2, 0, 0], [2, 0, 2]] | [0, 2] | [3, -1] | [3, 6] | [-1, 3] | [3, 3] |

## B · loot · 4a73d511ca72b40

[JaredLGillespie/LeetCode](https://github.com/JaredLGillespie/LeetCode/blob/ba84c192fb9995dd48ddc6d81c3153488dd3c698/Python/house-robber.py#L5) · `rob` at line 5

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 08c6b4a51f319f | `a` → `t` | [[1, 2, 4], [1, 4, 4]] | [2, 4] | [3, 0] | [5, 7] | [0, 3] | [8, 8] |
| 1ba4e669f4ed38 | `b` → `j` | [[0, 0, 1], [0, 0, 3]] | [1, 3] | [1, 4] | [5, 7] | [4, 1] | [4, 4] |

## B · profit · 1208c823f883604

[saurabhchris1/Algorithm-Pratice-Questions-LeetCode](https://github.com/saurabhchris1/Algorithm-Pratice-Questions-LeetCode/blob/ea4a7d6a78d86c8619f91a75594de8eea264bcca/Best_Time_to_Buy_and_Sell_Stock.py#L22) · `maxProfit` at line 22

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 83507336c31b22 | `Min` → `j` | [[3, 3, 3], [4, 4, 4]] | [3, 4] | [4, 2] | [1, 0] | [2, 4] | [2, 2] |
| 104a9bea775f99 | `Min` → `m` | [[2, 2, 0], [4, 4, 3]] | [0, 3] | [4, 0] | [4, 1] | [0, 4] | [4, 4] |

## A · sum · 330ec3775847e97

[AnthonyNeu/LeetCode](https://github.com/AnthonyNeu/LeetCode/blob/488782d3f1e759da2d32b4e82dbf55b96c431244/Python/Maximum%20Subarray.py#L23) · `maxSubArray` at line 23

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0a0728f55447af | `current` → `f` | [[4, -3, 0], [4, -1, 0]] | [1, 3] | [4, -3] | [5, 7] | [-3, 4] | [4, 4] |
| 23f0bad0f43405 | `current` → `c` | [[2, -3, -1], [-1, 2, -1]] | [0, 1] | [2, -3] | [2, 3] | [-3, 2] | [2, 2] |

## A · profit · 6ebadc16a73bf45

[Jae7777/Leetcode](https://github.com/Jae7777/Leetcode/blob/ebc28b940a29ba22496d1be26cba8460eccb9540/101-200/121.py#L5) · `maxProfit` at line 5

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 19d6bea3e7b25e | `lowest` → `g` | [[4, 4, 2], [4, 4, 4]] | [2, 4] | [3, 2] | [1, 0] | [2, 3] | [1, 1] |
| b86c2208c18fd9 | `lowest` → `n` | [[4, 4, 1], [4, 3, 3]] | [1, 3] | [3, 1] | [2, 0] | [1, 3] | [2, 2] |

## B · sum · f4c2f54665adf78

[sebandrien/Leetcode-blind-75](https://github.com/sebandrien/Leetcode-blind-75/blob/6569634ab78c9fcf6d4f4ce2c548cd74674dd793/53.%20Maximum%20Subarray/main.py#L2) · `maxSubArray` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 9dba64b9687739 | `curSum` → `q` | [[4, 2, -3], [4, 2, -1]] | [3, 5] | [4, -3] | [7, 9] | [-3, 4] | [6, 6] |
| 79c2a57fb37c4d | `curSum` → `l` | [[4, 4, -3], [4, 4, -1]] | [5, 7] | [2, -3] | [8, 9] | [-3, 2] | [8, 8] |

## A · loot · 3debbc0abce22de

[JimengShi/Leetcode-Data-Structures-Algorithms](https://github.com/JimengShi/Leetcode-Data-Structures-Algorithms/blob/a3a341369a8acd86c29f8fba642f856d6ea2fd0a/15%20Dynammic%20Programming/198.%20House%20Robber.py#L29) · `rob` at line 29

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 113aff56df12c0 | `yes` → `h` | [[3, 4, 1], [4, 0, 1]] | [4, 5] | [3, 4] | [8, 9] | [4, 3] | [8, 8] |
| 307283518e497f | `yes` → `k` | [[1, 2, 2], [2, 2, 2]] | [3, 4] | [1, 3] | [6, 7] | [3, 1] | [5, 5] |

## A · product · 3e654a208eec724

[xidongc/py_leetcode](https://github.com/xidongc/py_leetcode/blob/6340687dbbdfaaa07c9ec2420c9b9e260d2ab231/subarray/max-product-subarray.py#L3) · `maxProduct` at line 3

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 03f4bdea580d0d | `maxN` → `f` | [[2, 0, 0], [-1, 0, 2]] | [0, 2] | [3, -2] | [3, 6] | [-2, 3] | [3, 3] |
| ba5eeb884af9f9 | `maxN` → `l` | [[3, 0, 0], [3, 0, 2]] | [0, 2] | [2, -1] | [3, 4] | [-1, 2] | [3, 3] |

## B · product · 4165013be32a65c

[PranavGBharadwaj2004/LeetCode-Solutions](https://github.com/PranavGBharadwaj2004/LeetCode-Solutions/blob/0d4d0682c18b457f24bce8126aa50f1278a91bee/152-maximum-product-subarray/maximum-product-subarray.py#L4) · `maxProduct` at line 4

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| e493da07ff4be9 | `max_prod` → `e` | [[3, 0, -1], [3, -1, -1]] | [0, 3] | [2, -2] | [4, 6] | [-2, 2] | [4, 4] |
| 017eed39f028e7 | `max_prod` → `u` | [[2, 0, -1], [2, -1, -1]] | [0, 2] | [3, -1] | [3, 6] | [-1, 3] | [3, 3] |

## B · loot · 144d325598f4df9

[AndrewChan8/LeetCode](https://github.com/AndrewChan8/LeetCode/blob/98e77d9a07b545e691685924738c2f22a3c2e63f/Arrays/Medium/198/198.py#L16) · `rob` at line 16

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 6295fa2d95c8b8 | `r1` → `h` | [[1, 1, 4], [1, 3, 4]] | [1, 3] | [4, 0] | [5, 7] | [0, 4] | [9, 9] |
| 160aae87ae08be | `r1` → `a` | [[3, 0, 2], [3, 4, 2]] | [3, 4] | [4, 1] | [7, 8] | [1, 4] | [9, 9] |

## B · profit · eadbf2520ade6fb

[iamminji/leetcode](https://github.com/iamminji/leetcode/blob/c03e56fabe4951168e43b92e95ec12abe35100a8/%F0%9F%99%82easy/0121.Best-Time-to-Buy-and-Sell-Stock/best_time_to_buy_and_sell_stock.py#L10) · `maxProfit` at line 10

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 784d9116245077 | `buy` → `f` | [[2, 2, 2], [4, 3, 3]] | [2, 3] | [3, 2] | [1, 0] | [2, 3] | [1, 1] |
| c03563847eaa4c | `buy` → `s` | [[4, 1, 1], [3, 3, 3]] | [1, 3] | [3, 1] | [2, 0] | [1, 3] | [2, 2] |

## A · sum · e443343e6dc0c45

[syedrizwan15/leetcode-solutions](https://github.com/syedrizwan15/leetcode-solutions/blob/4a38ae10072b9af9626fe8a378a88e571571d771/0053-maximum-subarray/0053-maximum-subarray.py#L2) · `maxSubArray` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| d9178982265db3 | `curr_sum` → `u` | [[4, 4, -3], [4, 4, -1]] | [5, 7] | [2, -1] | [8, 9] | [-1, 2] | [8, 8] |
| b83002ddfe3286 | `curr_sum` → `c` | [[2, -1, 0], [-1, 2, 0]] | [1, 2] | [4, -3] | [5, 6] | [-3, 4] | [4, 4] |

## A · profit · b308b1a96649b4f

[praneethreddyganta/LeetCode-Solutions](https://github.com/praneethreddyganta/LeetCode-Solutions/blob/4533f86bee2f402859cf2fe35f82735bdc6c6ba6/0121-best-time-to-buy-and-sell-stock/0121-best-time-to-buy-and-sell-stock.py#L2) · `maxProfit` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 7001e19c0c5ddc | `buy` → `e` | [[4, 3, 3], [4, 4, 4]] | [3, 4] | [4, 3] | [1, 0] | [3, 4] | [1, 1] |
| ee7e27b6997e03 | `buy` → `y` | [[0, 1, 0], [3, 4, 4]] | [0, 3] | [2, 0] | [2, 1] | [0, 2] | [2, 2] |

## B · sum · 52b7ffd482ceab4

[anmolkorla111-tech/leetcode-solutions](https://github.com/anmolkorla111-tech/leetcode-solutions/blob/90ebf19a16cd63c15c985e6ab121f15013aecb48/arrays/maximum-subarray.py#L2) · `maxSubArray` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 236934d5588c01 | `current_sum` → `g` | [[2, 4, -3], [2, 4, -1]] | [3, 5] | [4, -3] | [7, 9] | [-3, 4] | [6, 6] |
| a109b9db3f3f96 | `current_sum` → `j` | [[2, -1, -1], [-1, 2, -1]] | [0, 1] | [2, -1] | [2, 3] | [-1, 2] | [2, 2] |

## A · loot · cc982dabeb017f9

[cathoderay/algoclub](https://github.com/cathoderay/algoclub/blob/74cc36aa5336635fa818e4720a59c48435549af5/2025-02-16/problem3/idea3.py#L5) · `rob` at line 5

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 07abc86a0e0705 | `b` → `e` | [[1, 4, 2], [4, 0, 2]] | [4, 6] | [0, 3] | [7, 9] | [3, 0] | [7, 7] |
| 9fc8c53565c81f | `a` → `q` | [[1, 0, 4], [1, 2, 4]] | [1, 2] | [4, 0] | [5, 6] | [0, 4] | [9, 9] |

## A · product · 32ce0dcb8c943ca

[RafaelJohn9/LeetHub](https://github.com/RafaelJohn9/LeetHub/blob/32815403857049d6193b5d2463c2e634eeffd915/152-maximum-product-subarray/maximum-product-subarray.py#L2) · `maxProduct` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 13eb611bf363ef | `max_product` → `a` | [[2, 0, -1], [0, -2, -1]] | [0, 2] | [3, 0] | [3, 6] | [0, 3] | [3, 3] |
| 7aebe6b860f6cc | `max_product` → `e` | [[0, 3, -2], [3, -1, 2]] | [0, 2] | [2, 0] | [3, 4] | [0, 2] | [3, 3] |

## B · product · 3506c908883b6fc

[soumasish/leetcodely](https://github.com/soumasish/leetcodely/blob/0c0eff14a444ed5aba3eba4269b5d14721b3dfae/python/maximum_product_subarray.py#L9) · `maxProduct` at line 9

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0258ff3e7278ba | `max_prod` → `o` | [[3, -2, 0], [3, 0, 2]] | [0, 2] | [2, -2] | [3, 4] | [-2, 2] | [3, 3] |
| 0f7362e94d4a80 | `max_prod` → `k` | [[2, 0, 0], [-1, 0, 2]] | [0, 2] | [3, 0] | [3, 6] | [0, 3] | [3, 3] |

## B · loot · f79e736d4c724d7

[ptobarra/live-coding-practice](https://github.com/ptobarra/live-coding-practice/blob/e1aa2261afe4c40f1efed6f24475bbc02494cac2/18-house_robber.py#L6) · `rob` at line 6

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4a1d3aec626880 | `prev_prev` → `b` | [[1, 0, 1], [0, 2, 1]] | [1, 2] | [3, 2] | [4, 5] | [2, 3] | [5, 5] |
| 7ec4db44b9573f | `prev_prev` → `d` | [[2, 1, 3], [2, 4, 3]] | [2, 4] | [3, 0] | [5, 7] | [0, 3] | [8, 8] |

## B · profit · 66eceda783f65b8

[quibler7/LeetCode-BLIND-75](https://github.com/quibler7/LeetCode-BLIND-75/blob/e6fb0059e960467a32217e61aa0ce51fce12f241/Sliding%20Window/Best%20Time%20to%20Buy%20And%20Sell%20Stock.py#L2) · `maxProfit` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| c105dd9c19900e | `lowest` → `i` | [[1, 1, 1], [4, 4, 3]] | [1, 3] | [3, 1] | [2, 0] | [1, 3] | [2, 2] |
| 360a207712251a | `lowest` → `a` | [[2, 3, 0], [4, 3, 4]] | [0, 3] | [4, 0] | [4, 1] | [0, 4] | [4, 4] |

## A · sum · 3d4ccf115779bea

[AryaLolusare2712/LeetCode-DSA-SQL](https://github.com/AryaLolusare2712/LeetCode-DSA-SQL/blob/2d8263aa98cb41928a3918c99df39876d4763737/0053-maximum-subarray/0053-maximum-subarray.py#L2) · `maxSubArray` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3bba05e6c71999 | `currSum` → `y` | [[2, 2, -3], [4, -1, -1]] | [1, 2] | [4, -3] | [5, 6] | [-3, 4] | [4, 4] |
| 3f158d46676889 | `currSum` → `h` | [[2, 4, -3], [2, 4, -1]] | [3, 5] | [2, -1] | [6, 7] | [-1, 2] | [6, 6] |

## B · sum · 20d5a7bb4de0f45

[Garvit244/Leetcode](https://github.com/Garvit244/Leetcode/blob/a1d31ff0f9f251f3dd0bee5cc8b191b7ebbccc29/1-100q/53.py#L12) · `maxSubArray` at line 12

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| f410cd4988b9ef | `currSum` → `x` | [[4, 2, -3], [2, 4, -1]] | [3, 5] | [2, -3] | [6, 7] | [-3, 2] | [6, 6] |
| 00cc06179bf9fb | `currSum` → `w` | [[2, -1, -1], [0, 2, -1]] | [0, 1] | [4, -3] | [4, 5] | [-3, 4] | [4, 4] |

## A · profit · f38c6b03aaab306

[artekr/LeetCode](https://github.com/artekr/LeetCode/blob/7e9590e47d6aef8fff4e0a0e55e7641837cc6fa2/algorithms/python/BestTimeToBuyAndSellStock/BestTimeToBuyAndSellStock.py#L4) · `maxProfit` at line 4

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| d562bdf75f8fc7 | `buy` → `y` | [[3, 0, 1], [3, 4, 1]] | [0, 3] | [2, 0] | [2, 1] | [0, 2] | [2, 2] |
| 0356f723d42094 | `buy` → `j` | [[0, 2, 1], [2, 4, 1]] | [0, 2] | [4, 0] | [4, 3] | [0, 4] | [4, 4] |

## A · loot · 6c1618cefcfeaa3

[leeguandong/Leetcode-hot100-python](https://github.com/leeguandong/Leetcode-hot100-python/blob/a02735f5d49cdebc5bd279d6761ddf4637f02f41/15-%E5%8A%A8%E6%80%81%E8%A7%84%E5%88%92/%E6%89%93%E5%AE%B6%E5%8A%AB%E8%88%8D.py#L24) · `rob` at line 24

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1cf0dd44240c17 | `pre` → `s` | [[1, 0, 4], [1, 4, 4]] | [1, 4] | [4, 2] | [7, 8] | [2, 4] | [9, 9] |
| 6e563adbbed565 | `cur` → `o` | [[1, 1, 0], [0, 1, 4]] | [1, 4] | [1, 4] | [5, 8] | [4, 1] | [5, 5] |

## A · product · b5bbd06cae79d13

[Tejas07PSK/fraz-leetcode-hot-250](https://github.com/Tejas07PSK/fraz-leetcode-hot-250/blob/a56d370a3a0932749e6f92c03ae9f664b34f4dfd/Dynamic%20Programming/max_prod_subarr.py#L2) · `maxProduct` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 5a10c492676f59 | `curr_max` → `a` | [[0, 2, -2], [-2, -1, -2]] | [0, 2] | [3, 0] | [3, 6] | [0, 3] | [3, 3] |
| 692a4fdd5e7488 | `curr_max` → `m` | [[-1, 2, 0], [0, 0, 2]] | [0, 2] | [3, -1] | [3, 6] | [-1, 3] | [3, 3] |

## B · product · f389bb3c3c9f641

[nivia007/75](https://github.com/nivia007/75/blob/37d869eab32ac60ce16ae46bb91304222c000892/src/maximum-product-subarray.py#L21) · `maxProduct` at line 21

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 062b40f3b63428 | `curMaxProd` → `r` | [[0, 2, -1], [-1, 2, -1]] | [0, 2] | [3, 0] | [3, 6] | [0, 3] | [3, 3] |
| 5b4d0bed0e9733 | `curMaxProd` → `l` | [[2, -1, 0], [-1, 0, 2]] | [0, 2] | [3, -1] | [3, 6] | [-1, 3] | [3, 3] |

## B · loot · ddf6396ff832e3d

[AbhinavB7/Blind-75---Leetcode-Problems](https://github.com/AbhinavB7/Blind-75---Leetcode-Problems/blob/38f50d254256e8b7d11681ce9e9e73c8c04d61ca/1-D%20Dynamic%20Programming/House%20Robber.py#L2) · `rob` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 07c40cc8b3946e | `num1` → `m` | [[2, 3, 2], [3, 2, 2]] | [4, 5] | [1, 4] | [8, 9] | [4, 1] | [7, 7] |
| 4a949755dae78c | `num1` → `s` | [[0, 1, 3], [1, 0, 3]] | [3, 4] | [0, 4] | [7, 8] | [4, 0] | [5, 5] |

## B · profit · 0d382ad42fe5835

[karthikjagari/Leetcode](https://github.com/karthikjagari/Leetcode/blob/ccccbd9d6dfeeca020904a38f0834809073955c1/0121-best-time-to-buy-and-sell-stock/0121-best-time-to-buy-and-sell-stock.py#L2) · `maxProfit` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 7512c98498e83b | `min_price` → `d` | [[3, 2, 2], [4, 4, 3]] | [2, 3] | [3, 2] | [1, 0] | [2, 3] | [1, 1] |
| 130ae263995d41 | `min_price` → `g` | [[2, 2, 2], [4, 4, 4]] | [2, 4] | [3, 0] | [1, 0] | [0, 3] | [3, 3] |

## A · sum · 9fa1e293cc974c4

[cnkyrpsgl/leetcode](https://github.com/cnkyrpsgl/leetcode/blob/87fd47d0fba0e5f26f399dd3d9162eef430cc773/solutions/python3/53.py#L2) · `maxSubArray` at line 2

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| f9b14c151f6808 | `sm` → `y` | [[-1, 4, -3], [-1, 4, -1]] | [0, 2] | [4, -3] | [5, 7] | [-3, 4] | [4, 4] |
| fbf33e115065ad | `sm` → `c` | [[-3, 4, -1], [-3, 2, 2]] | [0, 1] | [2, -3] | [5, 6] | [-3, 2] | [4, 4] |

## A · profit · c2290b43658648e

[GioiaZheng/Leetcode-Solutions](https://github.com/GioiaZheng/Leetcode-Solutions/blob/e907a4d0b98656745e2e9f21185f92088543f6f7/problems/0121-best-time-to-buy-and-sell-stock/solution.py#L4) · `maxProfit` at line 4

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 52d7fddfe56460 | `min_price` → `c` | [[0, 1, 0], [3, 4, 4]] | [0, 3] | [4, 0] | [4, 1] | [0, 4] | [4, 4] |
| dd2865c8a9a10b | `min_price` → `n` | [[2, 1, 1], [4, 4, 4]] | [1, 4] | [4, 1] | [3, 0] | [1, 4] | [3, 3] |

## B · sum · c06a0f74aebb81f

[chandansgowda/leetcode-python](https://github.com/chandansgowda/leetcode-python/blob/f7296341676da5f4a8e1e23c9268e837ce8e1ca6/001-500/053.py#L10) · `maxSubArray` at line 10

| Block | Variable | Prefixes | States | Active-tail | Returns | Quiet-tail | Returns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| aba015229d8fb3 | `curSum` → `z` | [[4, 2, -3], [4, 2, -1]] | [3, 5] | [2, -1] | [6, 7] | [-1, 2] | [6, 6] |
| 3452ca11f06b42 | `curSum` → `j` | [[2, -3, 0], [2, -1, 0]] | [0, 1] | [2, -3] | [2, 3] | [-3, 2] | [2, 2] |
