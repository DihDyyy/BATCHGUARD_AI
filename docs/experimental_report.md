# BÁO CÁO THỰC NGHIỆM MACHINE LEARNING — BATCHGUARD AI

Tài liệu tổng hợp toàn bộ quy trình thu thập dữ liệu, làm sạch, trích xuất đặc trưng, huấn luyện và đánh giá 3 mô hình Học máy thực hiện trực tiếp bên trong môi trường cô lập **VMware Windows 11 Guest (`C:\BATCHGUARD_AI`)**.

---

## 1. Môi trường thực nghiệm

- **Hệ điều hành thực nghiệm**: Windows 11 Home Single Language 64-bit (`10.0.26300`) bên trong VMware Workstation (`C:\BATCHGUARD_AI`).
- **Môi trường Python độc lập**: `C:\BATCHGUARD_AI\.venv_ml` (Python `3.11.9`).
- **Thư viện chính**: `scikit-learn 1.5.2`, `lightgbm 4.5.0`, `pandas 2.2.3`, `numpy 1.26.4`, `joblib 1.4.2`, `matplotlib 3.9.3`, `seaborn 0.13.2`.
- **Nguyên tắc cô lập**: Tải trực tiếp từ Internet vào VMware Guest, không tải qua máy thật, không thực thi bất kỳ mẫu `.bat`/`.cmd` nào, không vô hiệu hóa Windows Defender.

---

## 2. Dataset Windows Batch thực tế (`.bat` / `.cmd`)

### 2.1. Nguồn dữ liệu công khai
- **Nhóm Benign (`label = 0`)**:
  - `fkie-cad/windowsScripts` (`71` mẫu xác minh Benign; loại `19` mẫu cấu hình phòng lab nhạy cảm sang `Unknown`)
  - `npocmaka/batch.scripts` (`120` mẫu xác minh Benign)
  - `tyler-macinnis/windows-batch-toolkit` (`102` mẫu xác minh Benign)
- **Nhóm Malicious (`label = 1`)**:
  - `SoulSploit/Malware` (`4` mẫu)
  - Các repository nghiên cứu Batch malware / Batch virus công khai trên GitHub (`SparkScratch-P/batch-virus`, `thisisshubhamkumar/virus-creation-windows-.bat-files-`, `HackWeiser360/VirusKingdom`, `LemonSec/Redteam-batch-files`, `FALTOSPLOITER/Windows-BatchFileMalware`, `anusthan12/Batch_Virus_Codes`, `rohitcoder/Virus-Store---batch-and-vbs-based-virus`, `sachinl0har/BAT-v_1.8`, `Dhruv-Pindawala/Malicious-batch-files`, `palahsu/Malware-Smog` và các kho mã độc `.bat` đã xác minh).

### 2.2. Kiểm toán chất lượng nhãn & Chống rò rỉ dữ liệu (Data Leakage)
1. **Loại bỏ nhiễu nhãn từ tìm kiếm tự động**: Qua kiểm toán thủ công toàn bộ repository tải về, đã loại `10` kho công cụ tiện ích / diệt virus (`51` tệp như `Shortcut-Virus-Remover`, `AviraCL`, `BakunaParaSaUSB`, `CWP-Utilities`, `speedup-windows10`, `ir-rescue`...) sang nhãn `Unknown` để loại khỏi tập huấn luyện có giám sát.
2. **Tổng bản ghi `manifest.csv`**: `579` mẫu (`76 Unknown` bị loại).
3. **Khử trùng lặp 2 tầng**:
   - Khử trùng lặp tuyệt đối theo `SHA-256` nội dung gốc.
   - Khử gần-trùng lặp theo dấu vân tay ngữ nghĩa `semantic_fp` (bỏ dòng trống, comment, chuẩn hóa khoảng trắng/chữ thường): loại thêm `12` bản sao gần giống nhau giữa các fork.
4. **Tập mẫu hợp lệ cuối cùng**: **491 mẫu `.bat`/`.cmd` duy nhất** (`293 Benign`, `198 Malicious`, `0` lỗi trích xuất đặc trưng).
5. **Chia Stratified 70% / 15% / 15% (`random_seed = 42`)** với kiểm chứng không giao nhau cả `SHA-256` lẫn `semantic_fp`:

| Tập dữ liệu | Tổng mẫu | Benign (`0`) | Malicious (`1`) | Tỉ lệ |
| :--- | :---: | :---: | :---: | :---: |
| **Train** | 343 | 205 | 138 | 69.86% |
| **Validation** | 74 | 44 | 30 | 15.07% |
| **Test (độc lập)** | 74 | 44 | 30 | 15.07% |
| **Tổng cộng** | **491** | **293** | **198** | **100%** |

---

## 3. Hệ thống trích xuất đặc trưng phiên bản hóa (`v1.0.0`)

- **Số chiều**: `46` đặc trưng số liên tục/rời rạc (`schema_sha256: 01c4466687c21a33098358ea2e725a4fc48a768206b73c9e8c65e656654dd428`).
- **8 nhóm đặc trưng**:
  1. `command_frequency` (8): tổng lệnh, số lệnh duy nhất, tần suất `powershell`, `cmd`, `reg`, `net/curl/certutil`, `del/rd`, `copy/move`.
  2. `command_categories` (6): số phát hiện theo nhóm PowerShell, mạng, persistence, defense evasion, registry, process execution.
  3. `string_features` (6): độ dài ký tự, Shannon entropy, số ứng viên Base64, số chuỗi Base64 giải mã được, từ khóa nghi ngờ, số đường dẫn tệp.
  4. `url_ip_features` (4): số URL, IPv4, domain, khóa Registry.
  5. `obfuscation_features` (7): cờ phát hiện làm rối, điểm làm rối, số ký tự caret `^`, cắt biến `:~`, thay thế biến, tách ngoặc kép `""`, tỉ lệ ký tự đặc biệt.
  6. `script_structure_features` (7): tổng dòng, dòng không rỗng, tỉ lệ comment, số nhãn `:label`, biến môi trường gán, `EnableDelayedExpansion`, độ dài dòng lớn nhất.
  7. `behavior_features` (4): thao tác tệp, trinh sát hệ thống, truy cập thông tin xác thực, số chuỗi hành vi tương quan.
  8. `suspicious_pattern_features` (4): điểm rủi ro tĩnh, số cảnh báo mức Cao, mức Nghiêm trọng, tổng số phát hiện.

---

## 4. Kết quả thực nghiệm trên tập Test độc lập (74 mẫu)

Tối ưu siêu tham số bằng `GridSearchCV` (5-fold Stratified CV, tiêu chí `F1`) hoàn toàn trên tập Train; tập Test chỉ dùng đúng 1 lần để đánh giá cuối cùng:

| Mô hình | CV F1 (5-fold) | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR | TN / FP / FN / TP | Thời gian Train | Suy luận (ms/mẫu) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **TF-IDF + Calibrated Linear SVM** (`svm_v1.0.0`) | `0.9751` | **94.59%** | **96.43%** | **90.00%** | **93.10%** | **0.9871** | **2.27%** | `43 / 1 / 3 / 27` | `40.5338s` | `0.8969 ms` |
| **Random Forest Classifier** (`random_forest_v1.0.0`) | `0.9091` | **90.54%** | **87.10%** | **90.00%** | **88.52%** | **0.9473** | **9.09%** | `40 / 4 / 3 / 27` | `14.7205s` | `0.0370 ms` |
| **LightGBM Classifier** (`lightgbm_v1.0.0`) | `0.9394` | **86.49%** | **81.25%** | **86.67%** | **83.87%** | **0.9136** | **13.64%** | `38 / 6 / 4 / 26` | `2.9286s` | `0.0153 ms` |

---

## 5. Phân tích & Nhận xét học thuật

1. **TF-IDF + Linear SVM vượt trội nhất trên tập mẫu thực tế (`F1 = 93.10%`, `ROC-AUC = 0.9871`, `FPR = 2.27%`)**:
   - Biểu diễn ký tự `char_wb` n-gram `(2, 4)` và `(3, 5)` bắt rất tốt các cụm cú pháp đặc thù của nhiều biến thể Batch virus cổ điển và hiện đại, kể cả những mẫu ngắn hoặc phá hoại đơn giản.
   - Chỉ gây `1` báo động giả trên `44` mẫu Benign (`FPR = 2.27%`), phù hợp làm mô hình mặc định cho sản phẩm.
2. **Random Forest (`F1 = 88.52%`, `ROC-AUC = 0.9473`) và LightGBM (`F1 = 83.87%`, `ROC-AUC = 0.9136`)**:
   - Chạy cực nhanh ở pha suy luận (`0.015 – 0.037 ms/mẫu`) và dễ giải thích theo từng đặc trưng hành vi.
   - Độ chính xác thấp hơn TF-IDF+SVM trên tập mẫu GitHub do một số mẫu Batch virus cổ điển sử dụng chuỗi lệnh phá hoại ngắn (vòng lặp vô hạn, `assoc`, `shutdown`) trước khi mở rộng tập luật tĩnh `DST-001..005`.
3. **Giá trị của kiến trúc kết hợp (Static Analysis + ML + ReAct AI Agent)**:
   - Kết hợp điểm tĩnh theo ngữ cảnh (55%) với xác suất ML (45%) cùng cơ chế kiểm chứng bằng chứng theo dòng giúp hệ thống vừa giữ độ chính xác phát hiện cao, vừa giải thích minh bạch lý do cảnh báo cho chuyên viên SOC.

---

## 6. Đường dẫn sản phẩm thực nghiệm trên VMware (`C:\BATCHGUARD_AI`)

- Manifest & chia tập: `C:\BATCHGUARD_AI\data\metadata\manifest.csv`, `split_report.json`
- Bảng so sánh & JSON metrics: `C:\BATCHGUARD_AI\reports\evaluation\comparison.csv`, `C:\BATCHGUARD_AI\reports\metrics\metrics.json`
- Biểu đồ: `C:\BATCHGUARD_AI\reports\charts\confusion_matrix.png`, `roc_curve.png`
- Log huấn luyện: `C:\BATCHGUARD_AI\logs\training_log.txt`
- Gói Export đã xác thực SHA-256: `C:\BATCHGUARD_AI\export\{svm,random_forest,lightgbm}\`
