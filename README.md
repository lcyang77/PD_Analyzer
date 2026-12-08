# PD Analyzer - USB-PD 中文分析器

> 项目构建指令： .\build_windows.ps1

这个项目用于解析 USB-PD 抓包工具导出的 SQLite 数据库，以及功率计导出的曲线 CSV（`ElapsedTime,Unix,VBUS,IBUS,DP,DM,CC1,CC2,TEMP,CHARGE,ENERGY,PWR` 格式）。现在同时提供中文桌面 GUI 和兼容原有用法的命令行工具，并能生成 Markdown、JSON、Raw JSON 和 CSV 报告。

解析内核和命令行入口仍是根目录下的 `parse_pd_sqlite.py`，功率计 CSV 解析内核是 `parse_pd_csv.py`，两者都只依赖 Python 标准库。桌面端位于 `pd_analyzer_gui`，使用 PySide6、pyqtgraph 和 NumPy。

## 中文桌面 GUI

桌面端当前提供：

- SQLite 完整性和 schema 校验，全程只读打开抓包。
- 功率计曲线 CSV：自动识别表头、跳过坏行，并给出充电量/能量/温度等中文结论。
- 中文概览、消息统计和自动分析结论。
- VBUS、IBUS、功率、CC1、CC2 联动波形；CSV 含 D+/D− 与温度时自动追加对应波形行。
- 自动降采样、缩放、平移、游标和 PD 关键事件标记；缩放和平移只作用于时间轴，纵轴自动适配当前可见数据。
- 协议包搜索、类别筛选和一键隐藏 GoodCRC。
- 协议包列表与解码字段支持复制单元格或多行文字。
- 包列表与波形双向定位。
- 分层查看分析仪封装、PD Header、PDO/RDO、EPR 和原始 Hex。
- 可选时间区间加载。
- 按填写的时间区间另存为单个 SQLite 抓包。
- 一键导出 Markdown、JSON、CSV、曲线索引和波形截图。
- 文件拖放、最近文件和后台加载，长抓包不会阻塞主界面。
- 界面全中文：波形右键菜单、坐标轴/绘图选项面板、导出对话框以及 Qt 标准控件菜单（复制/粘贴、消息框按钮等）均已汉化。

首次安装建议使用项目专用虚拟环境：

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

启动 GUI 并自动打开当前样本（SQLite 或 CSV 均可）：

```powershell
.venv\Scripts\python.exe run_gui.py source\pd_EPR.sqlite
.venv\Scripts\python.exe run_gui.py source\不恢复充电.csv
```

也可以不带文件参数启动，然后通过“打开”按钮或拖放文件：

```powershell
.venv\Scripts\python.exe run_gui.py
```

运行测试和代码检查：

```powershell
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\ruff.exe check parse_pd_sqlite.py run_gui.py pd_analyzer_gui tests
```

构建 Windows 目录版应用：

```powershell
.\build_windows.ps1
```

构建结果位于 `dist\PDAnalyzer\PDAnalyzer.exe`。如需单文件版本，可运行 `./build_windows.ps1 -OneFile`；单文件首次启动会比目录版慢。

### 截取一段 SQLite 抓包

打开 SQLite 抓包，在工具栏填写起止时间，直接点击 **导出区间 SQLite…** 并选择文件名。「应用」用于预览区间，可以跳过。支持秒数、`MM:SS.sss` 和 `HH:MM:SS.sss`。单端留空表示延伸到文件起点或终点，两端留空表示导出全部抓包记录。

例如，对样本 `pd_EPR.sqlite` 输入 `2.300` 至 `2.400`，会得到一个含 15 个协议包、21 个采样点的 `.sqlite` 文件。两个端点都包含在区间内，协议包列表的搜索条件与「隐藏 GoodCRC」仅影响显示。

片段保留原始时间、Raw 字节、采样列和同一时间戳下的记录顺序。导出范围是 `pd_table`、`pd_chart` 以及源库中已有的 `pd_table_key`。截取时，有 `Time` 的辅助键表也按区间筛选，标准无时间戳的键表仅保留结构。重新打开片段时，若某个 Request 依赖的 Source Capabilities 或扩展消息的前一分块落在区间外，相应解码上下文会缺失。需要解读该协商过程时，可将起点提前到能力通告或首个分块。

### 复制协议包文字

在「协议包」页，右键单元格选择 **复制单元格**，即可单独取得时间戳、中文摘要或字段值。用 Ctrl 或 Shift 选择多行后按 **Ctrl+C**，会按界面顺序复制所选行，列之间用制表符分隔，可直接粘贴到 Excel。右侧解码树也支持这两种操作。包标题、原始帧和 PD Payload 可以直接选中文字后复制。

## 适用的数据格式

### 功率计曲线 CSV

`parse_pd_csv.py` 与 GUI 面向功率计（POWER-Z / Shizuku 一类 USB 测试仪）导出的逐采样 CSV：

```text
ElapsedTime,Unix,VBUS,IBUS,DP,DM,CC1,CC2,TEMP,CHARGE,ENERGY,PWR
0:00:00.000, 0.000,4.967291,4e-05,2.5774,2.5785,0.0641,0.0004,,1.1111111e-08,5.5e-08,0.000198
```

解析规则：

- 列按名称匹配（大小写、标点不敏感），列顺序和缺列都允许；至少要有 VBUS 和 IBUS。
- 时间轴优先取 `ElapsedTime`（支持 `H:MM:SS.sss` 或纯秒数），否则取 `Unix`；若 `Unix` 是
  epoch 时间戳会自动平移为从 0 开始。缺时间戳的行会被跳过并计数。
- 缺失或非法数值记为 NaN，曲线在该处断开；乱序行按时间重排。
- 没有 `PWR` 列时功率按 VBUS×IBUS 计算；`CHARGE`（Ah）与 `ENERGY`（Wh）用于统计累计充入电量和能量。
- GUI 打开文件时按内容分发：SQLite 魔数按数据库解析，`.csv` 后缀或可识别的曲线表头按 CSV 解析。
- CSV 中没有 PD 协议包，协议包页为空；“导出完整分析”会生成 `*.curve.md` 与 `*.curve.json`。

### SQLite 抓包

脚本面向下面这种 SQLite schema：

```text
pd_chart(Time REAL, VBUS REAL, IBUS REAL, CC1 REAL, CC2 REAL)
pd_table(Time REAL, Vbus REAL, Ibus REAL, Raw BLOB)
pd_table_key(key INTEGER)
```

其中：

- `pd_chart` 是连续模拟量采样，包含 VBUS、IBUS、CC1、CC2。
- `pd_table` 是协议包或抓包事件，核心字段是 `Raw`。
- `pd_table_key` 当前样本为空，脚本只统计它的行数。
- `Time` 字段是抓包相对时间，单位为秒。`pd_chart.Time` 对应曲线采样时间，`pd_table.Time` 对应协议包/事件时间。

`Raw` 字段使用 6 字节抓包工具封装：

```text
byte 0       低 6 位 = Raw 总长度 - 1，高 2 位 = 工具标志位
bytes 1..4  抓包时间戳，毫秒，小端
byte 5      抓包工具上下文/tag
bytes 6..   USB-PD payload，payload 从 16-bit PD header 开始
```

也就是说，这类文件里有两层时间信息：

- SQLite 表里的 `Time REAL`，脚本以这个字段作为统一过滤基准。
- `pd_table.Raw` 的 bytes 1..4，脚本会解出为 `packets[].frame.capture_time_ms`，并计算 `table_time_vs_frame_ms_delta` 用来验证两者是否对齐。

## 快速使用

在项目根目录运行：

```powershell
python parse_pd_sqlite.py --format both --pretty-json
```

默认情况下，如果 `source` 目录下只有一个 `.sqlite` 文件，脚本会自动使用它。

生成结果：

```text
parsed\pd_EPR.codex.md
parsed\pd_EPR.codex.json
parsed\pd_EPR.chart.raw.csv
parsed\pd_EPR.chart.index.md
parsed\pd_EPR.chart.events.json
```

也可以显式指定数据库：

```powershell
python parse_pd_sqlite.py source\pd_EPR.sqlite --format both --pretty-json
```

只输出 Markdown 到控制台：

```powershell
python parse_pd_sqlite.py --format markdown
```

只输出 JSON 到文件：

```powershell
python parse_pd_sqlite.py --format json -o parsed\pd_EPR.codex.json --pretty-json
```

只输出 raw JSON 到文件：

```powershell
python parse_pd_sqlite.py --format raw -o parsed\pd_EPR.raw.json --pretty-json
```

查看帮助：

```powershell
python parse_pd_sqlite.py --help
```

曲线导出可以单独控制：

```powershell
python parse_pd_sqlite.py --format both --chart-export all
python parse_pd_sqlite.py --format both --chart-export none
python parse_pd_sqlite.py --format markdown --chart-export index
python parse_pd_sqlite.py --format markdown --chart-export raw
```

`--chart-export auto` 是默认值：使用 `--format both` 时自动导出曲线三件套，其他模式默认不额外写曲线文件。

### Raw JSON

`--format raw` 输出的是低层时间线数组，不包含统计摘要或文件元数据。每条记录保留模拟量采样，并带有关键 PD 协议事件标记：

```json
{
  "timestamp_s": 17.067,
  "vbus_v": 0.047,
  "ibus_a": 0.0,
  "cc": {
    "cc_v": null,
    "cc1_v": 0.001,
    "cc2_v": 3.258
  },
  "dpdm": {
    "dp_v": null,
    "dm_v": null,
    "dpdm_v": null
  },
  "source_cap": null,
  "request": null,
  "accept": null,
  "ps_rdy": null
}
```

当前样例库的 `pd_chart` 只有 `Time/VBUS/IBUS/CC1/CC2`，没有 DP/DM 列，所以 `dpdm` 内字段会是 `null`。如果后续数据库里存在 `DP`、`DM`、`D+`、`D-` 或 `DPDM` 这类列，脚本会自动识别并写入。

`source_cap`、`request`、`accept`、`ps_rdy` 默认是 `null`；如果该时间点存在对应 `pd_table` 协议包，则填入包时间、包序号、PD header 和摘要。`source_cap` 会附带 PDO 列表，`request` 会附带 RDO 解码结果。如果协议包时间点没有完全重合的曲线采样，raw JSON 会额外插入一条同时间事件行。

raw 输出同样支持时间区间：

```powershell
python parse_pd_sqlite.py --format raw --start-s 0:00:17.067 --end-s 0:01:25.550 -o parsed\capture.raw.json --pretty-json
```

## 按时间区间解析

可以用 `--start-time` 和 `--end-time` 只解析指定的相对时间区间，单位为秒，边界为闭区间：

```powershell
python parse_pd_sqlite.py source\大功率到53W后设备超载未出现断充.sqlite --format both --pretty-json --start-time 17 --end-time 34
```

也可以使用短别名。时间参数支持秒数、`MM:SS.sss`、`HH:MM:SS.sss`：

```powershell
python parse_pd_sqlite.py --format both --start-s 17.388 --end-s 17.388
python parse_pd_sqlite.py --format both --start-s 0:00:17.067 --end-s 0:01:25.550
```

其中 `0:00:17.067` 会被解析为 `17.067s`，`0:01:25.550` 会被解析为 `85.55s`。

启用时间过滤后：

- 主 Markdown、主 JSON、`*.chart.raw.csv`、`*.chart.index.md`、`*.chart.events.json` 都只输出区间内数据。
- `database.tables` 仍保留原始表总行数，`time_filter.matching_rows` 给出区间命中的 `pd_chart` 和 `pd_table` 行数。
- `packets[]` 只包含区间内协议包；但脚本会读取区间开始前的 `pd_table` 作为解码上下文，所以窗口内的 `Request` 仍可正确关联前面的 `Source_Capabilities`。
- 自动文件名会追加时间后缀，避免覆盖全量报告，例如：

```text
parsed\大功率到53W后设备超载未出现断充.t17-34s.codex.md
parsed\大功率到53W后设备超载未出现断充.t17-34s.chart.raw.csv
```

## 输出文件说明

### Markdown

`.codex.md` 是给人和 Codex 快速阅读的摘要，包含：

- 数据库表规模。
- `Codex Notes`，也就是最重要的协议结论。
- PD/analyzer 包时间线。
- Source PDO、Request、VDM、Extended message 摘要。
- VBUS/IBUS/CC1/CC2 的聚合统计。
- 关键模拟量阈值首次跨越时间。

建议让 Codex 优先读取这个文件。

### JSON

`.codex.json` 是完整结构化数据，适合需要继续自动分析时读取。关键入口：

- `database`：数据库路径、大小、表行数。
- `capture_summary`：协议包数量、时间范围、消息类型计数。
- `codex_notes`：自动提炼的关键结论。
- `chart_summary`：8 万多条模拟量采样的聚合摘要，避免 Codex 直接加载全量采样。
- `packets[]`：逐包解析结果。

每个 `packets[]` 里包含：

- `frame`：6 字节工具封装、原始 hex、payload hex。
- `pd`：USB-PD header 字段、消息类型、角色、message id、extended header 等。
- `decoded`：已知语义解码，例如 PDO、RDO、Structured VDM、Extended payload。

### 曲线三件套

使用 `--format both` 时，脚本还会导出 `pd_chart` 的完整曲线数据和低上下文索引：

```text
*.chart.raw.csv
*.chart.index.md
*.chart.events.json
```

`*.chart.raw.csv` 保存 `pd_chart` 的全部原始采样点，列格式固定为：

```text
sample_index,time_s,vbus_v,ibus_a,cc1_v,cc2_v
```

CSV 每个采样点占一行，另有 1 行表头。行号映射规则是：

```text
raw_csv_line = sample_index + 1
```

`*.chart.index.md` 是 Codex 优先读取的曲线导航文件，包含：

- 高信号时间线，例如 VBUS/IBUS 阈值首次跨越、各通道最大值/最小值。
- 每个事件对应的 `sample_index` 和 `raw_csv_line`。
- 每个通道的最大 1 秒变化窗口，用于快速定位爬升、跌落和突变区域。
- 每个通道的自适应曲线点数量。

`*.chart.events.json` 是结构化曲线索引，包含：

- `high_signal_timeline`：跨通道关键事件时间线。
- `channels.<通道>.threshold_crossings`：阈值跨越点。
- `channels.<通道>.largest_1s_changes`：最大 1 秒变化窗口。
- `channels.<通道>.adaptive_curve.points`：按曲线误差保留的自适应节点。

自适应节点不是固定间隔抽样，而是按曲线对直线插值的偏离程度保留拐点。平稳段会被压缩，爬升、跌落和拐点会保留更多节点。默认每个通道最多保留 160 个节点，可以通过下面参数调整：

```powershell
python parse_pd_sqlite.py --format both --chart-max-points 240
```

## 当前样本的关键结论

对 `source\pd_EPR.sqlite` 的解析结论：

- `pd_chart` 有 872 条模拟量采样，`pd_table` 有 124 条协议帧。
- 包含 42 条 Extended Control、9 条 EPR Source Capabilities 和 2 条 EPR Request。
- Extended Control 可进一步识别为 EPR Keep Alive 与 EPR Keep Alive Ack。
- 32 字节和 36 字节 EPR Source Capabilities 均能跨 chunk 完整重组。
- 最近一次完整能力包括 5V/3A、9V/3A、15V/3A、20V/5A、三组 PPS、28V/5A，以及 EPR AVS 15-28V、140W PDP。
- 两次 EPR Request 都请求 PDO1 5V/3A，消息携带的 PDO 副本与最近公布的能力一致。
- 当前模拟量 VBUS 保持约 5.165-5.246V，IBUS 为 0A；样本中没有实际切换到高压负载状态。

## 已支持的协议解码

脚本当前支持：

- USB-PD control message 类型识别，例如 `GoodCRC`、`Accept`、`PS_RDY`、`VCONN_Swap`。
- USB-PD data message 类型识别，例如 `Source_Capabilities`、`Request`、`Vendor_Defined`。
- EPR Request、EPR Mode、Source Info、Revision 消息类型。
- Extended message header 解码，包括 `data_size`、`chunked`、`chunk_number`、padding，并支持跨 chunk 重组。
- Extended Control，包括 EPR Get Capabilities 和 EPR Keep Alive。
- EPR Source/Sink Capabilities。
- Source/Sink PDO：
  - Fixed Supply
  - Battery
  - Variable Supply
  - SPR PPS APDO
  - SPR AVS APDO
  - EPR AVS APDO
- Request RDO，包含 object position、operating current/power、max current/power。
- EPR Request 中的 RDO、请求 PDO 副本及匹配校验。
- Structured VDM 基础字段。
- Discover Identity ACK 中的 VID、PID、bcdDevice、product type VDO。
- Extended payload 中可能出现的 little-endian VID 识别。

## 限制

- 厂商私有扩展数据不会被强行猜测成具体快充协议字段；脚本会保留原始 hex、word 和可能的 VID 线索。
- `pd_chart` 会全量导出为 CSV，但不会全量塞进主 JSON，避免 Codex 默认读取时占用过多上下文。
- 如果后续数据库 schema 或 Raw 封装格式变化，需要先对 `decode_frame()` 和表读取逻辑做适配。

## 给 Codex 的读取建议

后续分析这类数据时，建议按这个顺序读取：

1. 先读 `parsed\*.codex.md` 的 `Codex Notes` 和 `Packet Timeline`。
2. 看 `parsed\*.chart.index.md`，先用高信号时间线定位 VBUS/IBUS/CC1/CC2 的变化节点。
3. 如果需要完整结构化曲线节点，再读 `parsed\*.chart.events.json`。
4. 如果需要某个时间点附近的精确原始采样，只读取 `parsed\*.chart.raw.csv` 对应行号附近几十行。
5. 如果需要协议精确字段，再读 `parsed\*.codex.json` 的 `packets[].pd` 和 `packets[].decoded`。
6. 遇到厂商私有消息时，不要只看 message 名称，要同时看 `extended_data_hex`、`extended_data_words` 和 `possible_vendor_id_le`。

例如索引中显示某个事件位于 `raw_csv_line=889`，就只需要读取 CSV 的 870 到 910 行附近，而不是加载完整曲线。
