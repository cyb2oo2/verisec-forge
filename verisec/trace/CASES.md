# Upstream authors, pinned source lines and all crossed calls

The linked implementations belong to their respective authors. This project contributed the sampling, bounded specifications, crossed tests, model measurements and analysis. These are studies of function behavior, with no allegation of defects. Each source link goes to the original revision. [Transformation](mine.py) · [Registry](frame.json) · [Call IDs](catalog.json)

Read each row as program A first and B second. Each return pair follows the input order x then y. Both programs receive the same claim for both inputs.

## test · e1b09e8915b1

A · [Abdallah-Abdelrahman/leetcode](https://github.com/Abdallah-Abdelrahman/leetcode/blob/73865829aa5d7c2f03b201a2b717db048f000ee7/Trapping-Rain-Water/trw.py#L5) · water · `counter`

B · [BlakeBrown/LeetCode-Solutions](https://github.com/BlakeBrown/LeetCode-Solutions/blob/f8b7eda270c9f81a313dbc8f62cbf7585413190c/674%20-%20Longest%20Continuous%20Increasing%20Subsequence.py#L7) · run · `maxLCIS`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| e1b09e8915b10 | [0, 2, 3, 1, 3] | [3, 0, 3, 2, 1] | 3 | [2, 3] | [3, 2] |
| e1b09e8915b11 | [2, 0, 2, 3, 1] | [2, 2, 1, 0, 3] | 2 | [2, 3] | [3, 2] |

## test · ebf907861177

A · [936968629/leetcode](https://github.com/936968629/leetcode/blob/426ce158c1fdc30147313200baee0493f41c8c96/198.py#L2) · loot · `pre`

B · [huajianmao/pyleet](https://github.com/huajianmao/pyleet/blob/fd6bb9feb0cba0e17b59a6f706c423fc3e74c988/solutions/a0152maximumproductsubarray.py#L28) · product · `result`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| ebf9078611770 | [0, 0, 0, 2, 2] | [0, 0, 2, 0, 2] | 4 | [2, 4] | [4, 2] |
| ebf9078611771 | [2, 0, 3, 0, 1] | [2, 3, 1, 0, 0] | 3 | [6, 3] | [3, 6] |

## test · 9668f15a1b7a

A · [swm8023/leetcode-solution](https://github.com/swm8023/leetcode-solution/blob/865d3cc30cfcfb0c051455b2ba1adb32c8878457/20120108%20Container%20With%20Most%20Water.py#L8) · area · `ans`

B · [marryamabid/Leetcode](https://github.com/marryamabid/Leetcode/blob/ee0a64adaad941069fcd24944d56dd615332e3f8/0300-longest-increasing-subsequence/0300-longest-increasing-subsequence.py#L2) · inc · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 9668f15a1b7a0 | [0, 1, 2, 1, 0] | [2, 0, 1, 1, 0] | 2 | [2, 3] | [3, 2] |
| 9668f15a1b7a1 | [0, 1, 1, 2, 0] | [1, 0, 2, 1, 0] | 3 | [2, 3] | [3, 2] |

## test · 756d1c28744c

A · [zhaoaq/LEETCODE-HOT100-ACM-PYTHON](https://github.com/zhaoaq/LEETCODE-HOT100-ACM-PYTHON/blob/f0fc1db14f7ea0fb25bb4317584995e32d76ed95/problems/Two_Pointers/042_Trapping_Rain_Water/main.py#L5) · water · `res`

B · [melobarros/LeetCode-Curated-List-of-Top-75-Questions](https://github.com/melobarros/LeetCode-Curated-List-of-Top-75-Questions/blob/a8bec577b9797724ed4c67d56e95f102a8e0f19d/Array/Maximum-Product-Subarray.py#L20) · product · `output`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 756d1c28744c0 | [2, 0, 1, 1, 2] | [2, 1, 2, 0, 1] | 2 | [4, 2] | [2, 4] |
| 756d1c28744c1 | [1, 0, 2, 1, 2] | [2, 1, 0, 1, 2] | 4 | [2, 4] | [4, 2] |

## test · 9337e7d6b304

A · [singh1aryan/All-About-Python](https://github.com/singh1aryan/All-About-Python/blob/c2a7522bf6f8bfeb478a3a393a6b2398c061d4f5/leetcode/42.trapping%20rain%20water.py#L6) · water · `ans`

B · [atg-abhijay/Google-Interview-Prep](https://github.com/atg-abhijay/Google-Interview-Prep/blob/c1866c87c167e4c5b5e4e00f6dca50bc90bb4635/Dynamic-Programming/longest_increasing_subsequence_300.py#L11) · inc · `max_length`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 9337e7d6b3040 | [0, 2, 1, 1, 3] | [3, 1, 0, 2, 1] | 2 | [2, 3] | [3, 2] |
| 9337e7d6b3041 | [0, 1, 3, 0, 2] | [1, 0, 3, 0, 2] | 3 | [2, 3] | [3, 2] |

## test · d63bc2367334

A · [arsho/leetcode](https://github.com/arsho/leetcode/blob/39277fca7561d0138b6a676303cf7cbd12fa0c78/solutions/11_Container_With_Most_Water/solution_arsho.py#L12) · area · `max_area`

B · [KimHo-KH/Blind75](https://github.com/KimHo-KH/Blind75/blob/f205639514b20f0a2c7e6ac5d5fd5ac5686c79da/Sequences/MaxProductSubArray/solution.py#L2) · product · `result`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| d63bc23673340 | [0, 3, 0, 1, 3] | [1, 3, 3, 0, 0] | 3 | [9, 3] | [3, 9] |
| d63bc23673341 | [0, 1, 2, 3, 1] | [1, 3, 0, 1, 2] | 6 | [3, 6] | [6, 3] |

## test · f11aa636e749

A · [Gaurapatil1/DSA-](https://github.com/Gaurapatil1/DSA-/blob/424d481f99f1035b2331a60ade8064e9b351a2d1/0011-container-with-most-water/0011-container-with-most-water.py#L2) · area · `max_area`

B · [JushuangQiao/Python-LeetCode](https://github.com/JushuangQiao/Python-LeetCode/blob/74298f4674ae8e53ba1622df742ebced18b0bf1e/700/674.py#L2) · run · `ret`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| f11aa636e7490 | [0, 1, 0, 2, 2] | [0, 1, 2, 2, 0] | 3 | [3, 2] | [2, 3] |
| f11aa636e7491 | [0, 0, 1, 2, 3] | [2, 3, 0, 0, 1] | 2 | [2, 4] | [4, 2] |

## test · d37e376b776d

A · [harshah0/leetcode_solutions](https://github.com/harshah0/leetcode_solutions/blob/1b7836c7ef31abd06a49416850c80019917b6f79/0198-house-robber/0198-house-robber.py#L2) · loot · `max(dp)`

B · [tzhou2018/LeetCode](https://github.com/tzhou2018/LeetCode/blob/05d899d3efe669c92547073ce634c2a518bd3338/other/otherLeetcode/674findLengthOfLCIS.py#L9) · run · `ans`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| d37e376b776d0 | [0, 0, 1, 2, 1] | [2, 1, 0, 1, 0] | 3 | [2, 3] | [3, 2] |
| d37e376b776d1 | [0, 1, 2, 0, 0] | [0, 2, 0, 0, 1] | 2 | [2, 3] | [3, 2] |

## test · b114de9053a0

A · [mirzayasirabdullahbaig07/LeetCode-75](https://github.com/mirzayasirabdullahbaig07/LeetCode-75/blob/d54077edece3da38bfe667f2786135db936fc5e2/18_House_Robber.py#L2) · loot · `prev1`

B · [geeknonerd/leetcode](https://github.com/geeknonerd/leetcode/blob/436d3ea19961fc42070ddf13c0082281db9f17de/search/longest_increasing_subsequence.py#L45) · inc · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| b114de9053a00 | [0, 0, 1, 2, 0] | [1, 0, 0, 2, 0] | 2 | [2, 3] | [3, 2] |
| b114de9053a01 | [0, 0, 0, 1, 2] | [0, 0, 2, 0, 1] | 3 | [2, 3] | [3, 2] |

## test · 84d3278a7f06

A · [chelsey0527/Grind-75](https://github.com/chelsey0527/Grind-75/blob/4620b08d834ef74290c50187e6cdb92363df8cf4/Stack/42-TrappingRainWater/solution.py#L2) · water · `ans`

B · [huangyingw/Garvit244_Leetcode](https://github.com/huangyingw/Garvit244_Leetcode/blob/8450a95a966ef83b24ffe6450f06ce8de92b3efb/600-700q/674.py#L19) · run · `result`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 84d3278a7f060 | [1, 0, 0, 2, 3] | [1, 0, 2, 0, 3] | 2 | [2, 3] | [3, 2] |
| 84d3278a7f061 | [1, 2, 3, 0, 2] | [3, 0, 2, 1, 2] | 3 | [2, 3] | [3, 2] |

## test · d76d403d45c4

A · [RishabhPrabhu5/LeetCode](https://github.com/RishabhPrabhu5/LeetCode/blob/6b2acb84a40f668093f7e40605a585d63cc7066d/0198-house-robber/0198-house-robber.py#L2) · loot · `max(dp)`

B · [Junyangz/leetcode](https://github.com/Junyangz/leetcode/blob/5de48fbdcb61ce8a437255a119a4a3ae242ede52/152.maximum-product-subarray.py#L7) · product · `max(B)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| d76d403d45c40 | [0, 2, 2, 0, 0] | [2, 0, 0, 0, 2] | 2 | [2, 4] | [4, 2] |
| d76d403d45c41 | [0, 2, 3, 1, 0] | [2, 0, 1, 0, 3] | 6 | [3, 6] | [6, 3] |

## test · d63e838166d8

A · [sty945/leetcodePython](https://github.com/sty945/leetcodePython/blob/17a9447343b6e8190fee6ea3520e76191e9017fa/Array/11.%20Container%20With%20Most%20Water.py#L16) · area · `max_container`

B · [bannima/LeetCodeInAction](https://github.com/bannima/LeetCodeInAction/blob/844c968cc8c8908aa0836aac2c26ef4c7f739d86/dynamic_program/q300_longest_increasing_subsequence/solution.py#L13) · inc · `max(length)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| d63e838166d80 | [1, 2, 3, 0, 0] | [2, 3, 0, 1, 0] | 2 | [2, 3] | [3, 2] |
| d63e838166d81 | [0, 1, 1, 2, 3] | [1, 2, 3, 0, 1] | 4 | [3, 4] | [4, 3] |

## train · f72e175e0499

A · [Nerdcode/Leetcode-Grind75](https://github.com/Nerdcode/Leetcode-Grind75/blob/8146faccaac36dc8ad4d432b9db8fc14c2219ec4/Python/04_Best_time_to_buy_and_sell_stocks/04_Best_time_to_buy_and_sell_stocks.py#L2) · trade · `max_profit`

B · [KivenCkl/LeetCode](https://github.com/KivenCkl/LeetCode/blob/fcc97c66f8154a5d20c2aca86120cb37b9d2d83d/Problemset/longest-turbulent-subarray/longest-turbulent-subarray.py#L9) · turbulence · `res`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| f72e175e04990 | [2, 1, 0, 0, 3] | [3, 0, 0, 2, 1] | 3 | [3, 2] | [2, 3] |
| f72e175e04991 | [2, 0, 0, 2, 3] | [2, 3, 0, 0, 2] | 2 | [3, 2] | [2, 3] |

## train · 9228f0c82db8

A · [trajanikant/LeetCode](https://github.com/trajanikant/LeetCode/blob/fd4d7b19432c6d2667137cc329f62bf9cd70d49a/Python/0122-best-time-to-buy-and-sell-stock-ii.py#L2) · trades · `finalProfit`

B · [i-redbyte/leetcode](https://github.com/i-redbyte/leetcode/blob/11b12f46e73c4bec1e8ad5b4d7efaadd6e3d3802/medium/fruit%20into%20baskets/solution.py#L5) · pairs · `result`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 9228f0c82db80 | [2, 1, 2, 3, 0] | [2, 3, 1, 0, 2] | 2 | [2, 3] | [3, 2] |
| 9228f0c82db81 | [1, 2, 0, 1, 2] | [2, 1, 1, 0, 2] | 3 | [3, 2] | [2, 3] |

## train · 122c065f6718

A · [mozahu91/Leetcode-practice](https://github.com/mozahu91/Leetcode-practice/blob/38f2833a51cb6af6a5123dfeab66cf44293b2359/041%20Best%20Time%20to%20Sell%20Stock%20II.py#L10) · trades · `profit`

B · [swamyrayudu/dsa](https://github.com/swamyrayudu/dsa/blob/f092b04bbf49f4a6dbc35b098a3dbb7e75695acc/0746-min-cost-climbing-stairs/0746-min-cost-climbing-stairs.py#L2) · steps · `pre1`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 122c065f67180 | [1, 2, 2, 2, 0] | [2, 0, 2, 1, 2] | 1 | [1, 3] | [3, 1] |
| 122c065f67181 | [1, 0, 2, 2, 3] | [2, 2, 1, 3, 0] | 3 | [3, 2] | [2, 3] |

## train · e113902d5c2e

A · [adaggarwal/leetcode1992](https://github.com/adaggarwal/leetcode1992/blob/4e0cc19ae89050770a7a6d4ba5b330dc76c8dfdc/src/101-150/121.py#L28) · trade · `maxProf`

B · [librauee/leetcode](https://github.com/librauee/leetcode/blob/45c12c9cbaf2d0d87e2543b49f4b0cbf9096b3bf/Array/746.Min_Cost_Climbing_Stairs.py#L9) · steps · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| e113902d5c2e0 | [2, 1, 0, 0, 2] | [2, 2, 0, 0, 1] | 1 | [2, 1] | [1, 2] |
| e113902d5c2e1 | [2, 3, 0, 3, 0] | [3, 3, 0, 2, 0] | 3 | [3, 2] | [2, 3] |

## train · a89b12922d5f

A · [MennaEwas/LeetCode](https://github.com/MennaEwas/LeetCode/blob/6fa05832af8045590e33dec87414a5d6eadc60b0/122-best-time-to-buy-and-sell-stock-ii/122-best-time-to-buy-and-sell-stock-ii.py#L2) · trades · `profit`

B · [BruceWeng/Leetcode-Python](https://github.com/BruceWeng/Leetcode-Python/blob/10fed4a0b424a67f58f72b02d212421d21e48488/376.%20Wiggle%20Subsequence.py#L54) · wiggle · `max(up)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| a89b12922d5f0 | [0, 3, 0, 1, 2] | [1, 2, 0, 3, 0] | 5 | [5, 4] | [4, 5] |
| a89b12922d5f1 | [0, 2, 1, 0, 3] | [1, 3, 0, 2, 0] | 4 | [5, 4] | [4, 5] |

## train · ee08d86435c4

A · [notAryan10/Leetcode](https://github.com/notAryan10/Leetcode/blob/39e2bef152e679a3191db7b85bcf4a868f5d1a85/0121-best-time-to-buy-and-sell-stock/0121-best-time-to-buy-and-sell-stock.py#L2) · trade · `max_profit`

B · [HuKai97/Leetcode](https://github.com/HuKai97/Leetcode/blob/313617c8e0dd9f2de1cc67c408d68b1e05384c2e/5-%E8%B4%AA%E5%BF%83/%E7%AE%80%E5%8D%95%E5%B8%B8%E8%AF%86%E9%A2%98/Leetcode376.%20%E6%91%86%E5%8A%A8%E5%BA%8F%E5%88%97%EF%BC%883%EF%BC%89.py#L2) · wiggle · `res`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| ee08d86435c40 | [0, 0, 1, 1, 3] | [1, 1, 3, 0, 0] | 2 | [3, 2] | [2, 3] |
| ee08d86435c41 | [0, 0, 2, 3, 3] | [3, 3, 0, 0, 2] | 3 | [3, 2] | [2, 3] |

## train · e933fdc49236

A · [coderbabuaa/LeetCode](https://github.com/coderbabuaa/LeetCode/blob/b5663ccedf69699dee3ccfbc3d1d490a2c39b765/746-min-cost-climbing-stairs/746-min-cost-climbing-stairs.py#L2) · steps · `prev1`

B · [Firkraag/leetcode](https://github.com/Firkraag/leetcode/blob/1537000d81b8c8139e3fdbb19e00e89030b6137e/376-Wiggle-Subsequence/solution.py#L2) · wiggle · `length`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| e933fdc492360 | [0, 3, 1, 2, 2] | [2, 3, 2, 1, 0] | 3 | [3, 4] | [4, 3] |
| e933fdc492361 | [1, 2, 3, 3, 0] | [1, 3, 2, 0, 3] | 4 | [4, 3] | [3, 4] |

## train · 815ab0584f68

A · [ZaneBrackley/LeetCode-Solutions](https://github.com/ZaneBrackley/LeetCode-Solutions/blob/0174fce1140f745e10f01afffe90a29c59522a73/0122-best-time-to-buy-and-sell-stock-ii/0122-best-time-to-buy-and-sell-stock-ii.py#L2) · trades · `max_profit`

B · [RishabShetty16/leetcode-solutions](https://github.com/RishabShetty16/leetcode-solutions/blob/311472c4bf6af68e982de37d6276a172787ae6a5/0746-min-cost-climbing-stairs/0746-min-cost-climbing-stairs.py#L2) · steps · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 815ab0584f680 | [3, 1, 0, 2, 0] | [3, 2, 0, 1, 0] | 1 | [2, 1] | [1, 2] |
| 815ab0584f681 | [1, 1, 1, 0, 2] | [2, 1, 0, 1, 1] | 2 | [2, 1] | [1, 2] |

## train · 436c720b7ac0

A · [zxs1215/leetcode-solution](https://github.com/zxs1215/leetcode-solution/blob/9e243e48761467634f0d95d1f4c37f673587173b/code/121-best-time-to-buy-and-sell-stock.py#L1) · trade · `pro`

B · [liweiwei1419/Learning-Algorithms-with-Leetcode](https://github.com/liweiwei1419/Learning-Algorithms-with-Leetcode/blob/32646eaf38c85bffe3945191db86878f065fb4c5/dynamic-programming/0746-min-cost-climbing-stairs%EF%BC%88%E8%A1%A8%E6%A0%BC%E5%A4%8D%E7%94%A8%EF%BC%89.py#L5) · steps · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 436c720b7ac00 | [1, 1, 2, 0, 2] | [1, 2, 2, 0, 1] | 1 | [2, 1] | [1, 2] |
| 436c720b7ac01 | [2, 3, 3, 0, 1] | [3, 1, 2, 0, 3] | 3 | [1, 3] | [3, 1] |

## train · 01935139959d

A · [Eroica-cpp/LeetCode](https://github.com/Eroica-cpp/LeetCode/blob/07276bd11558f3d0e32bec768b09e886de145f9e/122-Best-Time-to-Buy-and-Sell-Stock-II/Python/Solution01.py#L23) · trades · `total`

B · [atharv-bhagade/ARB.dsa](https://github.com/atharv-bhagade/ARB.dsa/blob/1d270e48be7d20b64b4909f30cb4b76729d19286/0376-wiggle-subsequence/0376-wiggle-subsequence.py#L3) · wiggle · `cl`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 01935139959d0 | [1, 1, 3, 0, 3] | [1, 3, 1, 3, 0] | 5 | [5, 4] | [4, 5] |
| 01935139959d1 | [1, 3, 0, 2, 3] | [3, 0, 2, 1, 3] | 4 | [5, 4] | [4, 5] |

## train · d62c9e8c7cce

A · [AmirHossein-84/LeetCode](https://github.com/AmirHossein-84/LeetCode/blob/9d24da2f0b18fce77efefad8c5f52519e5f1c08b/0121-best-time-to-buy-and-sell-stock/0121-best-time-to-buy-and-sell-stock.py#L2) · trade · `max_profit`

B · [jlyang1990/LeetCode](https://github.com/jlyang1990/LeetCode/blob/921abbb1b0add8f92fb2d4e034950d8a31b9c90c/376.%20Wiggle%20Subsequence.py#L2) · wiggle · `count`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| d62c9e8c7cce0 | [0, 1, 2, 3, 3] | [3, 3, 0, 1, 2] | 2 | [3, 2] | [2, 3] |
| d62c9e8c7cce1 | [0, 2, 2, 2, 3] | [3, 0, 2, 2, 2] | 3 | [3, 2] | [2, 3] |

## train · b8295756c1b3

A · [saurabh47/Data-structures-and-algorithms](https://github.com/saurabh47/Data-structures-and-algorithms/blob/cbcdb21093b5014b9d0840c601046d0ed1b1c804/leetcode/problem_746.py#L5) · steps · `max(costs)`

B · [criszhou/LeetCode-Python](https://github.com/criszhou/LeetCode-Python/blob/6e051eb554d9cf6f424f1e0a77f3072adf7f64c4/376.%20Wiggle%20Subsequence.py#L2) · wiggle · `ret`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| b8295756c1b30 | [0, 3, 3, 2, 1] | [3, 0, 2, 3, 1] | 4 | [4, 3] | [3, 4] |
| b8295756c1b31 | [1, 3, 3, 2, 0] | [3, 0, 1, 3, 2] | 3 | [4, 3] | [3, 4] |

## train · fca5eb2b2fa1

A · [albertwh1te/leetcode](https://github.com/albertwh1te/leetcode/blob/53d3267639ba061bc06554558b7743ec0974516e/Python/122.py#L53) · trades · `profit`

B · [everbird/leetcode-py](https://github.com/everbird/leetcode-py/blob/b093920748012cddb77258b1900c6c177579bff8/2022/huahua_746_Min_Cost_Climbing_Stairs.py#L4) · steps · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| fca5eb2b2fa10 | [1, 1, 2, 2, 3] | [2, 1, 3, 1, 2] | 3 | [2, 3] | [3, 2] |
| fca5eb2b2fa11 | [3, 0, 0, 3, 0] | [3, 3, 0, 0, 0] | 0 | [3, 0] | [0, 3] |

## train · 5e48e2d1738a

A · [nasingfaund/Curated-List-of-Top-75-LeetCode-Questions-to-Save-Your-Time](https://github.com/nasingfaund/Curated-List-of-Top-75-LeetCode-Questions-to-Save-Your-Time/blob/d931caae8d723608d9a56bc6a5730a2cb93d4a01/array/buy_and_sell_stock.py#L6) · trade · `maximum`

B · [monkeyrocks785/DSA-Practice](https://github.com/monkeyrocks785/DSA-Practice/blob/d831ae3dd26cf9bc8fac8a1a922de8f59a43c68c/0746-min-cost-climbing-stairs/0746-min-cost-climbing-stairs.py#L2) · steps · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 5e48e2d1738a0 | [2, 0, 3, 1, 1] | [3, 2, 0, 1, 1] | 1 | [3, 1] | [1, 3] |
| 5e48e2d1738a1 | [0, 2, 1, 0, 2] | [2, 2, 0, 1, 0] | 2 | [2, 1] | [1, 2] |

## train · edbd14e0d133

A · [GuardianWang/LeetCode](https://github.com/GuardianWang/LeetCode/blob/b9821de3cac8da2dc7f0ad6c2905308a1c0dc5e1/CS-Notes/algorithm/greedy/Best-Time-to-Buy-and-Sell-Stock-II-%28Easy%29.py#L31) · trades · `res`

B · [z1ming/LeetCode-Notebook](https://github.com/z1ming/LeetCode-Notebook/blob/1dbd18114ed688ddeaa3ee83181d373dcc1429e5/source/Clarification/Dynamic_Programming/376.%E6%91%86%E5%8A%A8%E5%BA%8F%E5%88%97.py#L58) · wiggle · `count`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| edbd14e0d1330 | [0, 1, 1, 3, 3] | [1, 3, 3, 1, 0] | 3 | [3, 2] | [2, 3] |
| edbd14e0d1331 | [0, 1, 0, 3, 2] | [0, 3, 1, 0, 2] | 4 | [4, 5] | [5, 4] |

## train · f13522651774

A · [pcwu/leetcode](https://github.com/pcwu/leetcode/blob/cb5e58209d01376ddce840e6c03199578833afdb/121-best-time-to-buy-and-sell-stock/maxProfit.py#L2) · trade · `maxProfit`

B · [tiationg-kho/leetcode-pattern-500](https://github.com/tiationg-kho/leetcode-pattern-500/blob/c3ee9ee6e40d386600e0a3545844350a264c5b56/%5BM%5Ddynamic-programming/%5BM%5Ddynamic-programming/376-wiggle-subsequence.py#L2) · wiggle · `last_small`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| f135226517740 | [0, 1, 1, 1, 3] | [1, 3, 1, 1, 0] | 2 | [3, 2] | [2, 3] |
| f135226517741 | [0, 2, 2, 3, 3] | [3, 3, 2, 0, 2] | 3 | [3, 2] | [2, 3] |

## train · 1aece6b45d3c

A · [harryportal/DSA-Python](https://github.com/harryportal/DSA-Python/blob/f27ad7dc1b702e67450c8b06a31776b9560e5b81/Learning/Dynamic%20Programming.py#L25) · steps · `max(minimum)`

B · [zengtian006/LeetCode](https://github.com/zengtian006/LeetCode/blob/95ca845e40c7c9f8ba589a45332791d5bbf49bbf/Array/Leetcode%20376.%20Wiggle%20Subsequence.py#L2) · wiggle · `up`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 1aece6b45d3c0 | [1, 1, 2, 3, 1] | [2, 1, 1, 3, 1] | 3 | [4, 3] | [3, 4] |
| 1aece6b45d3c1 | [1, 2, 3, 1, 2] | [1, 3, 2, 2, 1] | 4 | [3, 4] | [4, 3] |

## train · 2baa089de5e5

A · [doubleZ0108/Leetcode](https://github.com/doubleZ0108/Leetcode/blob/789a315bfa158bb0dfacda9f85d549df6a7dfe46/python/122.%E4%B9%B0%E5%8D%96%E8%82%A1%E7%A5%A8%E7%9A%84%E6%9C%80%E4%BD%B3%E6%97%B6%E6%9C%BA-ii.py#L10) · trades · `ans`

B · [snehabvarghese/leetcode_solutions](https://github.com/snehabvarghese/leetcode_solutions/blob/04e9f65bd229eddda2d8acc4f5844c1b9c981cd4/0746-min-cost-climbing-stairs/0746-min-cost-climbing-stairs.py#L2) · steps · `max(dp)`

| Block | x | y | Claim | A | B |
| --- | --- | --- | --- | --- | --- |
| 2baa089de5e50 | [0, 2, 1, 1, 2] | [0, 2, 2, 1, 1] | 3 | [3, 2] | [2, 3] |
| 2baa089de5e51 | [1, 1, 2, 3, 0] | [1, 2, 1, 3, 0] | 2 | [2, 3] | [3, 2] |
