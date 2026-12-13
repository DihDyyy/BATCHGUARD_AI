# 🛡️ BATCHGUARD AI

**Hệ thống phát hiện và phân tích mã độc trong tệp Windows Batch (`.bat`, `.cmd`) kết hợp Phân tích tĩnh, Học máy (Machine Learning) và AI Agent.**

> **BatchGuard AI** giúp bạn kiểm tra một tệp `.bat` hoặc `.cmd` có an toàn hay không **mà không cần chạy tệp đó**, đồng thời chỉ rõ từng dòng lệnh nguy hiểm, chấm điểm rủi ro theo thang `0 – 100` và giải thích chi tiết bằng tiếng Việt dễ hiểu.

---

## ❓ Tại sao cần BatchGuard AI?

Trên Windows, nhiều loại mã độc (ransomware, trojan, dropper, virus phá hoại hệ thống...) thường được ngụy trang dưới dạng tệp lệnh đơn giản `.bat` hoặc `.cmd`. Chỉ cần người dùng bấm đúp nhầm, tệp có thể:
- Tự động tải thêm mã độc từ Internet qua `PowerShell`, `certutil`, `bitsadmin`, `mshta`.
- Che giấu câu lệnh thật bằng kỹ thuật làm rối mã (obfuscation) như chèn dấu `^`, cắt ghép biến môi trường, hoặc mã hóa Base64.
- Tắt Windows Defender, xóa bản sao lưu (Shadow Copies), ghi khóa tự khởi động vào Registry, hoặc phá hỏng hệ thống.

**BatchGuard AI** đọc tệp dưới dạng văn bản thuần (tuyệt đối không thực thi) để phát hiện sớm và giải thích rõ ràng lý do tệp bị cảnh báo.

---

## ✨ Tính năng nổi bật

- **🔍 Phân tích tĩnh không thực thi (Static Analysis)**:
  - Kiểm tra cấu trúc tập lệnh, biến môi trường, lệnh CMD, lệnh gọi PowerShell, thao tác tệp/thư mục, Registry, hành vi mạng, tiến trình và dấu hiệu cài cắm tự khởi động (persistence).
  - Tự động phát hiện và giải mã tĩnh các kỹ thuật làm rối mã (chèn ký tự `^`, tách dấu ngoặc kép `""`, cắt biến môi trường, giải mã Base64 trong bộ nhớ).
  - Đánh giá **theo ngữ cảnh chuỗi hành vi** (không kết luận vội vàng chỉ từ 1 lệnh quản trị đơn lẻ).
  - Chỉ rõ **số dòng cụ thể** chứa câu lệnh đáng ngờ để người dùng dễ đối chiếu.
- **🤖 Học máy phát hiện thông minh (Machine Learning)**:
  - Huấn luyện và so sánh 3 mô hình phổ biến: **TF-IDF + SVM**, **Random Forest**, **LightGBM** trên tập dữ liệu `.bat`/`.cmd` thực tế.
  - Trích xuất 46 đặc trưng có phiên bản hóa (`v1.0.0`) và kiểm tra tính toàn vẹn mô hình bằng mã băm `SHA-256`.
- **🧠 AI Agent theo kiến trúc ReAct (LangGraph)**:
  - Tự động điều phối 8 công cụ phân tích chuyên biệt theo chu trình *Suy luận → Hành động → Quan sát → Kết luận*.
  - Kết hợp điểm Phân tích tĩnh (55%) và Học máy (45%) để đưa ra phán quyết minh bạch, chống bịa đặt bằng chứng và chống tấn công Prompt Injection.
  - Chạy **miễn phí ngay lập tức** ở chế độ tất định nội bộ, hoặc có thể gắn thêm API Key của Gemini / OpenAI / Anthropic / Ollama tùy chọn qua tệp `.env`.
- **🖥️ Giao diện Web tiếng Việt trực quan**:
  - **Bảng điều khiển**: Theo dõi tổng quan số tệp đã quét, biểu đồ phân loại và trạng thái hệ thống.
  - **Phân tích tệp**: Kéo thả hoặc chọn tệp `.bat`/`.cmd`, xem tiến trình kiểm tra theo thời gian thực.
  - **Lịch sử phân tích & Báo cáo chi tiết**: Tìm kiếm, lọc theo mức độ rủi ro, xem nội dung tệp gốc (chỉ đọc) có tô đỏ dòng nguy hiểm và xuất báo cáo dạng **Markdown / JSON**.

---

## 🔄 Hệ thống hoạt động như thế nào?

```text
[Người dùng tải tệp .bat / .cmd]
               │
               ▼
 1. Kiểm tra an toàn đầu vào (định dạng, dung lượng ≤ 2MB, mã hóa, SHA-256)
               │
               ▼
 2. Phân tích tĩnh (đọc chữ, giải mã làm rối, tìm lệnh & chuỗi hành vi nguy hiểm)
               │
               ▼
 3. Trích xuất 46 đặc trưng & chấm xác suất bằng mô hình Học máy (ML)
               │
               ▼
 4. AI Agent ReAct tổng hợp bằng chứng, tính điểm rủi ro (0–100) & xuất báo cáo
```

### Cách đọc thang điểm rủi ro (`0 – 100`)
Điểm càng cao thì mức độ nguy hiểm càng lớn:
- 🟢 **`0 – 24.9` — An toàn (`Benign`)**: Tập lệnh sạch, không có dấu hiệu nguy hiểm đáng kể.
- 🟡 **`25 – 64.9` — Đáng ngờ (`Suspicious`)**: Có dấu hiệu bất thường, nên kiểm tra kỹ trước khi sử dụng.
- 🔴 **`65 – 100` — Độc hại (`Malicious`)**: Phát hiện nhiều chỉ dấu mã độc hoặc chuỗi hành vi tấn công rõ rệt.

---

## 🚀 Hướng dẫn cài đặt và chạy nhanh trên Windows

### Yêu cầu trước khi cài
- Windows 10 hoặc Windows 11 (64-bit)
- **Python 3.11** (64-bit)
- **Node.js 18+** (kèm `npm`)

### Bước 1: Tải mã nguồn về máy
```powershell
git clone https://github.com/DihDyyy/BATCHGUARD_AI.git
Set-Location BATCHGUARD_AI
```

### Bước 2: Cài đặt tự động môi trường Backend & Frontend
```powershell
.\scripts\setup_host.ps1
```

### Bước 3: Khởi chạy hệ thống
```powershell
.\scripts\start_host_app.ps1
```
*(Hoặc khởi chạy thủ công bằng 2 cửa sổ PowerShell:)*
```powershell
# Cửa sổ 1 — Backend (FastAPI)
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Cửa sổ 2 — Frontend (React)
Set-Location frontend
npm.cmd run dev
```

Sau khi chạy xong, mở trình duyệt và truy cập:
- **Giao diện ứng dụng**: http://127.0.0.1:5173
- **Tài liệu API (Swagger)**: http://127.0.0.1:8000/docs

### *(Tùy chọn)* Kết nối thêm LLM (Gemini / OpenAI / Ollama)
Ứng dụng **đã chạy đầy đủ mà không cần API Key**. Nếu muốn AI Agent viết giải thích bằng LLM bên ngoài, hãy sao chép tệp mẫu `configs\.env.example` thành `.env` ở thư mục gốc và điền thông tin nhà cung cấp (tuyệt đối không đưa `.env` lên Git):
```powershell
Copy-Item configs\.env.example .env
```

---

## 📊 Kết quả thực nghiệm Học máy (ML)

Để đảm bảo an toàn, toàn bộ quá trình tải dữ liệu mẫu `.bat`/`.cmd` thật từ GitHub và huấn luyện mô hình đều được thực hiện **cô lập hoàn toàn bên trong máy ảo VMware** (`C:\BATCHGUARD_AI`).

- **Tập dữ liệu thực tế**: **491 tệp `.bat`/`.cmd` duy nhất** (`293 An toàn`, `198 Độc hại`) sau khi kiểm toán loại bỏ nguồn nhiễu nhãn và khử trùng lặp 2 tầng (`SHA-256` + dấu vân tay nội dung chuẩn hóa).
- **Chia dữ liệu chuẩn mực (`seed = 42`)**: `343` huấn luyện (70%) / `74` kiểm định (15%) / `74` kiểm thử độc lập (15%) — cam kết không rò rỉ dữ liệu giữa các tập.

| Mô hình | Độ chính xác (Accuracy) | Độ chuẩn xác (Precision) | Độ phủ (Recall) | Điểm F1 | ROC-AUC | Tỉ lệ báo động giả (FPR) | Thời gian suy luận |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **TF-IDF + Linear SVM** *(Mặc định)* | **94.59%** | **96.43%** | **90.00%** | **93.10%** | **0.9871** | **2.27%** | `0.90 ms/tệp` |
| **Random Forest** | **90.54%** | **87.10%** | **90.00%** | **88.52%** | **0.9473** | **9.09%** | `0.04 ms/tệp` |
| **LightGBM** | **86.49%** | **81.25%** | **86.67%** | **83.87%** | **0.9136** | **13.64%** | `0.02 ms/tệp` |

> **Giải thích nhanh**: Mô hình **TF-IDF + Linear SVM** đạt hiệu quả tổng thể tốt nhất (`94.59%` độ chính xác, `ROC-AUC 0.9871`) và chỉ gây **1 báo động giả** trong `44` tệp sạch (`FPR = 2.27%`). Xem chi tiết biểu đồ ma trận nhầm lẫn và đường cong ROC trong thư mục [`reports/charts/`](reports/charts/).

---

## 🧩 Kiến trúc 2 môi trường an toàn (Máy thật & Máy ảo)

Để vừa thuận tiện lập trình vừa đảm bảo an toàn khi xử lý mẫu mã độc thật, dự án tách biệt rõ 2 môi trường:

| Môi trường | Vai trò chính |
| :--- | :--- |
| **Máy thật (Windows Host)** | Phát triển mã nguồn, chạy giao diện Web, Backend API, Phân tích tĩnh, AI Agent và suy luận bằng mô hình đã xác thực (không lưu kho mã độc thô). |
| **Máy ảo VMware (Windows Guest)** | Tải và lưu trữ Dataset mã độc `.bat`/`.cmd`, tiền xử lý, huấn luyện 3 mô hình Học máy, đánh giá và xuất mô hình kèm mã kiểm tra `SHA-256`. |

---

## 📁 Cấu trúc thư mục dự án

```text
BATCHGUARD_AI/
├── backend/                 # Máy chủ FastAPI (Python 3.11)
│   └── app/
│       ├── api/             # REST API tải tệp, lịch sử, trạng thái, xuất báo cáo
│       ├── core/            # Cấu hình tập trung, logging, kiểm tra bảo mật tệp
│       ├── static_analysis/ # Bộ phân tích tĩnh, giải mã làm rối & Rule Engine ngữ cảnh
│       ├── features/        # Bộ trích xuất 46 đặc trưng phiên bản hóa (8 nhóm)
│       ├── ml/              # Pipeline huấn luyện, đánh giá và suy luận ML
│       ├── agent/           # AI Agent ReAct xây dựng bằng LangGraph
│       ├── tools/           # 8 công cụ phân tích có cấu trúc cho AI Agent
│       └── database/        # Mô hình dữ liệu SQLAlchemy + SQLite
├── frontend/                # Giao diện Web React + TypeScript + Tailwind CSS
├── configs/                 # Tệp cấu hình mẫu (app_config.yaml, .env.example)
├── models/                  # Sổ đăng ký mô hình (registry.json) & metadata đã xác thực
├── reports/                 # Báo cáo thực nghiệm, bảng so sánh & biểu đồ PNG
├── scripts/                 # Bộ script PowerShell cài đặt, đồng bộ, huấn luyện & khởi chạy
├── tests/                   # 24 bài kiểm thử tự động (Unit & Integration tests)
└── docs/                    # Tài liệu kiến trúc, cài đặt, thực nghiệm và bảo mật
```

---

## 🔒 Cam kết an toàn & Kiểm thử

- **Không bao giờ thực thi tệp `.bat`/`.cmd` tải lên** — toàn bộ quá trình chỉ phân tích chuỗi văn bản trong bộ nhớ.
- **Không lưu API Key trong mã nguồn** — chỉ đọc từ biến môi trường (`.env`).
- **Chống Prompt Injection** — nội dung tệp không tin cậy không bao giờ đi vào System Prompt của AI và không thể làm sai lệch bằng chứng từ công cụ.
- Chạy toàn bộ 24 bài kiểm thử tự động bất kỳ lúc nào:
  ```powershell
  .\backend\.venv\Scripts\python.exe -m pytest -v
  ```

---

## 📚 Tài liệu chi tiết

- [Kiến trúc hệ thống](docs/architecture.md)
- [Hướng dẫn cài đặt Máy thật & Máy ảo VMware](docs/setup_host_and_vm.md)
- [Báo cáo thực nghiệm Machine Learning (491 mẫu thực tế)](docs/experimental_report.md)
- [Thiết kế an toàn & bảo mật hệ thống](docs/security_design.md)
