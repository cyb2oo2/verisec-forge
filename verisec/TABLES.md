# verisec · 全量结果

[研究结论](README.md) · [离线回放](explore.html) · [复核方法](REPRODUCE.md)

每行对应同一批 10 个项目、20 个版本、120 次函数调用。每个版本都有六次预算。生成判据只用变更前信息，两版复用同一份判据。随机策略按项目穷举取期望。

## 项目和证据

|项目与历史变更|组件|历史版本正常返回或异常|修复版|证据行号|
|---|---|---|---|---|
|[openlawlibrary/pygls](https://github.com/openlawlibrary/pygls/pull/304)|cursor|0|1|[D](https://github.com/openlawlibrary/pygls/blob/6139c71bb5b050a9be49ddcfdee356b54cbd55e6/pygls/workspace.py#L58-L70) · [C](https://github.com/openlawlibrary/pygls/blob/6139c71bb5b050a9be49ddcfdee356b54cbd55e6/pygls/workspace.py#L140-L143) · [A](https://github.com/openlawlibrary/pygls/blob/6139c71bb5b050a9be49ddcfdee356b54cbd55e6/tests/test_document.py#L175-L185)|
|[spdx/tools-python](https://github.com/spdx/tools-python/pull/719)|calendar|&#x27;2022-12-13T01:02:03.666666Z&#x27;|&#x27;2022-12-13T01:02:03Z&#x27;|[D](https://github.com/spdx/tools-python/blob/56fd6022e7ee817b7a37526266d8e3bef088647e/src/spdx_tools/spdx/datetime_conversions.py#L15-L18) · [R](https://github.com/spdx/tools-python/blob/56fd6022e7ee817b7a37526266d8e3bef088647e/src/spdx_tools/spdx/datetime_conversions.py#L7-L12) · [A](https://github.com/spdx/tools-python/blob/56fd6022e7ee817b7a37526266d8e3bef088647e/tests/spdx/test_datetime_conversions.py#L11-L12)|
|[Azure/WALinuxAgent](https://github.com/Azure/WALinuxAgent/pull/1039)|clock|-86400000|0|无|
|[Knio/pynmea2](https://github.com/Knio/pynmea2/pull/124)|sentence|False|True|[D](https://github.com/Knio/pynmea2/blob/2dab8f59045365463a33013cd1f95140943193fd/pynmea2/types/proprietary/ash.py#L31-L34) · [C](https://github.com/Knio/pynmea2/blob/2dab8f59045365463a33013cd1f95140943193fd/pynmea2/types/proprietary/ash.py#L20-L28) · [A](https://github.com/Knio/pynmea2/blob/2dab8f59045365463a33013cd1f95140943193fd/test/test_ash.py#L16-L23)|
|[pvlib/pvanalytics](https://github.com/pvlib/pvanalytics/pull/73)|interval|15.0|0.25|[D](https://github.com/pvlib/pvanalytics/blob/7104074be64de911ea2eafa6f97ddd3c1e444799/pvanalytics/features/orientation.py#L56-L60) · [C](https://github.com/pvlib/pvanalytics/blob/7104074be64de911ea2eafa6f97ddd3c1e444799/pvanalytics/features/orientation.py#L63-L66)|
|[vidstige/ar](https://github.com/vidstige/ar/pull/17)|archive|&#x27;x64\\Release\\pch.ob&#x27;|&#x27;x64\\Release\\pch.obj&#x27;|[C](https://github.com/vidstige/ar/blob/e0275f79281c1cc5d9f3f4622b8de3f76cf95a42/ar/archive.py#L109-L115) · [A](https://github.com/vidstige/ar/blob/e0275f79281c1cc5d9f3f4622b8de3f76cf95a42/ar/tests/test_windows.py#L13-L18)|
|[wearewhys/magnivore](https://github.com/wearewhys/magnivore/pull/12)|factor|50.0|50|[D](https://github.com/wearewhys/magnivore/blob/be723f7f575376d0ce25b0590bd46dcc6f34ace8/magnivore/Lexicon.py#L36-L39) · [A](https://github.com/wearewhys/magnivore/blob/be723f7f575376d0ce25b0590bd46dcc6f34ace8/tests/unit/Lexicon.py#L51-L61)|
|[santoshphilip/eppy](https://github.com/santoshphilip/eppy/pull/286)|angle|45|75|[C](https://github.com/santoshphilip/eppy/blob/43068da6e3769f187aecfa7256ad9f94c08b5115/eppy/function_helpers.py#L60-L66) · [D](https://github.com/santoshphilip/eppy/blob/43068da6e3769f187aecfa7256ad9f94c08b5115/eppy/geometry/surface.py#L134-L135) · [A](https://github.com/santoshphilip/eppy/blob/43068da6e3769f187aecfa7256ad9f94c08b5115/eppy/tests/geometry_tests/test_surface.py#L109-L119)|
|[dask/dask-jobqueue](https://github.com/dask/dask-jobqueue/pull/675)|memory|TypeError|&#x27;1K&#x27;|[D](https://github.com/dask/dask-jobqueue/blob/b07308ea36da20ba4a109e53799e1dc26b613762/dask_jobqueue/slurm.py#L115-L118) · [A](https://github.com/dask/dask-jobqueue/blob/b07308ea36da20ba4a109e53799e1dc26b613762/dask_jobqueue/slurm.py#L120-L129) · [C](https://github.com/dask/dask-jobqueue/blob/b07308ea36da20ba4a109e53799e1dc26b613762/dask_jobqueue/slurm.py#L93-L93)|
|[bokeh/bokeh](https://github.com/bokeh/bokeh/pull/6488)|epoch|TypeError|1462924800000.0|[D](https://github.com/bokeh/bokeh/blob/74cf9e9e173fe3dbff132bf94257310869f9614f/bokeh/util/serialization.py#L81-L93) · [A](https://github.com/bokeh/bokeh/blob/74cf9e9e173fe3dbff132bf94257310869f9614f/bokeh/util/tests/test_serialization.py#L53-L56)|

上表展示作者目标或组件投影。模型的实际计分输入见 [执行记录](observations.json)，其中 2 项投影和 1 项接口扩展单列。D 表示文档，A 表示旧断言或例子，C 表示调用方，R 表示对应解析器。

## 所有方法

main 为事前开放生成，menu 为补充的合法选项比较，expr 为提供函数开头后的断言补全。Q7、Q1、DS 分别表示 Qwen 7B、Qwen 1.5B 和 DeepSeek 1.3B。full、api、swap 分别提供真实、缺失和错配的旧证据。model 仅执行模型提案，hybrid 加入静态规则和证据筛选。

原报为旧版有报警的项目数。核实要求一条报警在修复版同一位置和完整测试集都通过。严格列另要求修复版没有任何报警。误报以十个修复版为分母。拒判包含无可用判据。耗时分为判据生成秒数与两版判定毫秒数，后者含离线配对统计，均不含目标函数执行。

|路线|正常 /8|直接 /5|原报 /10|核实 /10|严格 /10|漏检 /10|误报 /10|旧 / 修拒判|核实占全部报警|生成 s|判定 ms|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|crash|0|0|2|2|2|8|0|8 / 10|100.0%|0.000|0.093|
|shape|1|1|3|3|3|7|0|3 / 3|100.0%|0.000|0.253|
|review|3|2|5|5|5|5|0|3 / 4|100.0%|0.000|0.979|
|main/Q7/full/model|0|0|0|0|0|10|0|9 / 9|—|6.674|0.659|
|main/Q7/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|6.674|0.724|
|menu/Q7/full/model|0|0|6|0|0|10|8|0 / 0|0.0%|16.896|3.427|
|menu/Q7/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|16.896|2.461|
|expr/Q7/full/model|0|0|2|0|0|10|2|6 / 6|0.0%|28.605|2.302|
|expr/Q7/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|28.605|3.339|
|main/Q7/api/model|0|0|0|0|0|10|0|10 / 10|—|2.867|0.309|
|main/Q7/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|2.867|0.471|
|menu/Q7/api/model|0|0|4|0|0|10|7|0 / 0|0.0%|15.133|1.732|
|menu/Q7/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|15.133|1.794|
|expr/Q7/api/model|0|0|2|0|0|10|2|4 / 4|0.0%|24.273|2.943|
|expr/Q7/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|24.273|3.578|
|main/Q7/swap/model|0|0|1|0|0|10|1|9 / 9|0.0%|3.820|0.668|
|main/Q7/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|3.820|0.579|
|menu/Q7/swap/model|0|0|3|0|0|10|4|1 / 1|0.0%|19.397|1.482|
|menu/Q7/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|19.397|1.935|
|expr/Q7/swap/model|1|1|2|1|0|9|3|3 / 2|20.0%|26.510|2.503|
|expr/Q7/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|26.510|3.165|
|main/Q1/full/model|0|0|0|0|0|10|0|10 / 10|—|4.826|0.154|
|main/Q1/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|4.826|0.375|
|menu/Q1/full/model|5|3|8|5|4|5|4|0 / 0|41.7%|5.444|3.331|
|menu/Q1/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|5.444|2.734|
|main/Q1/api/model|0|0|0|0|0|10|0|10 / 10|—|5.429|0.116|
|main/Q1/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|5.429|0.230|
|menu/Q1/api/model|5|3|8|5|2|5|6|0 / 0|35.7%|4.058|1.662|
|menu/Q1/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|4.058|2.356|
|main/Q1/swap/model|0|0|0|0|0|10|0|10 / 10|—|4.385|0.114|
|main/Q1/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|4.385|0.233|
|menu/Q1/swap/model|5|3|8|5|4|5|4|0 / 0|41.7%|4.932|2.158|
|menu/Q1/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|4.932|1.746|
|main/DS/full/model|0|0|0|0|0|10|0|10 / 10|—|6.767|0.678|
|main/DS/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|6.767|0.376|
|menu/DS/full/model|1|0|6|1|0|9|6|0 / 0|8.3%|4.546|1.394|
|menu/DS/full/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|4.546|2.071|
|main/DS/api/model|0|0|0|0|0|10|0|10 / 10|—|5.928|0.369|
|main/DS/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|5.928|0.405|
|menu/DS/api/model|1|0|5|1|1|9|4|4 / 4|11.1%|3.228|0.817|
|menu/DS/api/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|3.228|1.134|
|main/DS/swap/model|0|0|0|0|0|10|0|10 / 10|—|6.010|0.386|
|main/DS/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|6.010|0.412|
|menu/DS/swap/model|2|0|4|2|1|8|3|2 / 2|28.6%|4.032|1.076|
|menu/DS/swap/hybrid|1|1|3|3|3|7|0|3 / 3|100.0%|4.032|1.784|

## 语言模型用量和判据格式

输入和生成量按实际非填充 token 统计。候选打分以读取的末位分布次数单列。补全包括路由成本，混合与模型路线共用输出，不能重复相加。

|路线|输入|生成|打分|可解析 /20|主动拒判|格式错误|表达式错误|生成 s|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|main/Q7/full|3598|395|0|1|2|15|2|6.674|
|menu/Q7/full|44546|0|196|18|2|0|0|16.896|
|expr/Q7/full|48715|463|196|10|2|0|8|28.605|
|main/Q7/api|3097|218|0|0|4|10|6|2.867|
|menu/Q7/api|34238|0|196|17|3|0|0|15.133|
|expr/Q7/api|37426|439|196|13|2|0|5|24.273|
|main/Q7/swap|3598|273|0|1|2|14|3|3.820|
|menu/Q7/swap|44670|0|196|14|6|0|0|19.397|
|expr/Q7/swap|48103|285|196|12|5|0|3|26.510|
|main/Q1/full|3598|345|0|0|0|20|0|4.826|
|menu/Q1/full|44546|0|196|20|0|0|0|5.444|
|main/Q1/api|3097|487|0|0|0|20|0|5.429|
|menu/Q1/api|34238|0|196|20|0|0|0|4.058|
|main/Q1/swap|3598|330|0|0|0|20|0|4.385|
|menu/Q1/swap|44670|0|196|20|0|0|0|4.932|
|main/DS/full|4023|1024|0|0|0|20|0|6.767|
|menu/DS/full|48450|0|196|13|7|0|0|4.546|
|main/DS/api|3474|1120|0|0|0|20|0|5.928|
|menu/DS/api|37206|0|196|6|14|0|0|3.228|
|main/DS/swap|4023|1027|0|0|0|20|0|6.010|
|menu/DS/swap|48586|0|196|10|10|0|0|4.032|

## 位置干预

同一物理变换指保持实际输入操作。相同标签指继续选同一个 T 编号。只有两次都选择了变换才进入这两个统计。

|模型|正常命中 前→后|误报 前→后|均选择变换|同一标签|同一物理变换|翻转重测 s|
|---|---:|---:|---:|---:|---:|---:|
|Q7|0 → 0|8 → 7|6|2|4|19.77|
|Q1|5 → 2|4 → 8|10|10|0|5.34|
|DS|1 → 0|6 → 5|3|3|0|4.50|

## 零模型基线与重复输入

|策略|正常命中 /8|核实 /10|误报 /10|
|---|---:|---:|---:|
|model|1.611|1.611|6.885|
|hybrid|1.556|3.556|2.430|
|equal1|4.000|4.000|4.000|
|nonnegative1|5.000|5.000|4.000|
|equal2|0.000|0.000|8.000|
|nonnegative2|1.000|1.000|8.000|

model 和 hybrid 是在同一词表均匀抽取性质、变换关系和来源的精确期望。equal1 和 equal2 是固定比较某一变换前后是否相等，nonnegative 再检查数值结果非负。后四项在看到结果后才构造。

|完整证据路线|额外八组正常命中数|额外八组误报数|每组都成立的项目|
|---|---|---|---|
|crash|0, 0, 0, 0, 0, 0, 0, 0|0, 0, 0, 0, 0, 0, 0, 0|memory, epoch|
|shape|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|review|3, 3, 3, 3, 3, 3, 3, 3|0, 0, 0, 0, 0, 0, 0, 0|cursor, calendar, sentence, memory, epoch|
|main/Q7/full/model|0, 0, 0, 0, 0, 0, 0, 0|0, 0, 0, 0, 0, 0, 0, 0|—|
|main/Q7/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|menu/Q7/full/model|0, 0, 0, 0, 0, 0, 0, 0|8, 8, 8, 8, 8, 8, 8, 8|—|
|menu/Q7/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|expr/Q7/full/model|0, 0, 0, 0, 0, 0, 0, 0|2, 2, 2, 2, 2, 2, 2, 2|—|
|expr/Q7/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|main/Q1/full/model|0, 0, 0, 0, 0, 0, 0, 0|0, 0, 0, 0, 0, 0, 0, 0|—|
|main/Q1/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|menu/Q1/full/model|5, 5, 5, 5, 5, 5, 5, 5|4, 4, 4, 4, 4, 4, 4, 4|cursor, calendar, clock, sentence, archive|
|menu/Q1/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|main/DS/full/model|0, 0, 0, 0, 0, 0, 0, 0|0, 0, 0, 0, 0, 0, 0, 0|—|
|main/DS/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|
|menu/DS/full/model|1, 1, 1, 1, 1, 1, 1, 1|6, 6, 6, 6, 6, 6, 6, 6|sentence|
|menu/DS/full/hybrid|1, 1, 1, 1, 1, 1, 1, 1|0, 0, 0, 0, 0, 0, 0, 0|calendar, memory, epoch|

每个策略的 Wilson 区间和逐项目配对检验见 [results.json](results.json)。原始记录可区分表达式错误、缺来源、旧例冲突、无法计算和未重复。
