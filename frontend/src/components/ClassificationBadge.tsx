const CLASSIFICATION_LABELS: Record<string, string> = {
  Benign: 'An toàn',
  Suspicious: 'Đáng ngờ',
  Malicious: 'Độc hại',
  Unknown: 'Chưa xác định',
};

const SEVERITY_LABELS: Record<string, string> = {
  critical: 'Nghiêm trọng',
  high: 'Cao',
  medium: 'Trung bình',
  low: 'Thấp',
  info: 'Thông tin',
};

const CATEGORY_LABELS: Record<string, string> = {
  powershell: 'PowerShell',
  obfuscation: 'Làm rối mã',
  network: 'Hành vi mạng',
  persistence: 'Duy trì bền bỉ',
  defense_evasion: 'Né tránh phòng vệ',
  registry: 'Registry',
  file_ops: 'Thao tác tệp',
  process_execution: 'Thực thi tiến trình',
  reconnaissance: 'Thu thập thông tin',
  credential_access: 'Đánh cắp thông tin xác thực',
  script_structure: 'Cấu trúc kịch bản',
};

export function translateCategory(category: string): string {
  return CATEGORY_LABELS[category] ?? category;
}

export function ClassificationBadge({ label }: { label: string }) {
  const styles: Record<string, string> = {
    Benign: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    Suspicious: 'bg-amber-50 text-amber-700 border-amber-200',
    Malicious: 'bg-red-50 text-red-700 border-red-200',
    Unknown: 'bg-slate-100 text-slate-600 border-slate-200',
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
        styles[label] ?? styles.Unknown
      }`}
    >
      {CLASSIFICATION_LABELS[label] ?? label}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: 'bg-red-100 text-red-800 border-red-300',
    high: 'bg-orange-50 text-orange-700 border-orange-200',
    medium: 'bg-amber-50 text-amber-700 border-amber-200',
    low: 'bg-blue-50 text-blue-700 border-blue-200',
    info: 'bg-slate-100 text-slate-600 border-slate-200',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold border ${
        styles[key] ?? styles.info
      }`}
    >
      {SEVERITY_LABELS[key] ?? severity}
    </span>
  );
}
