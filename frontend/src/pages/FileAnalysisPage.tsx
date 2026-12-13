import { useState, type ChangeEvent, type DragEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  FileCode2,
  Loader2,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { uploadBatchFile } from '../services/api';
import type { AnalysisDetail } from '../types/system';

async function computeClientSha256(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const PIPELINE_STEPS = [
  'Kiểm tra hợp lệ & tính SHA-256',
  'Phân tích tĩnh & phát hiện làm rối mã',
  'Trích xuất đặc trưng & dự đoán ML',
  'Tổng hợp bằng chứng bằng AI Agent ReAct',
];

export function FileAnalysisPage() {
  const navigate = useNavigate();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [clientHash, setClientHash] = useState<string>('');
  const [analyzing, setAnalyzing] = useState(false);
  const [activeStep, setActiveStep] = useState<number>(-1);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisDetail | null>(null);

  const handleSelectFile = async (file: File | null) => {
    setError(null);
    setResult(null);
    setActiveStep(-1);
    setSelectedFile(file);
    if (file) {
      try {
        const hash = await computeClientSha256(file);
        setClientHash(hash);
      } catch {
        setClientHash('(sẽ tính trên máy chủ Backend)');
      }
    } else {
      setClientHash('');
    }
  };

  const onInputChange = (e: ChangeEvent<HTMLInputElement>) => {
    void handleSelectFile(e.target.files?.[0] ?? null);
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const f = e.dataTransfer.files?.[0] ?? null;
    void handleSelectFile(f);
  };

  const handleAnalyze = async () => {
    if (!selectedFile) return;
    setAnalyzing(true);
    setError(null);
    setResult(null);
    setActiveStep(0);

    const timer = window.setInterval(() => {
      setActiveStep((prev) => (prev < 3 ? prev + 1 : prev));
    }, 350);

    try {
      const detail = await uploadBatchFile(selectedFile);
      window.clearInterval(timer);
      setActiveStep(4);
      setResult(detail);
    } catch (err) {
      window.clearInterval(timer);
      setActiveStep(-1);
      setError(err instanceof Error ? err.message : 'Quá trình phân tích thất bại.');
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Phân tích tệp</h1>
        <p className="text-sm text-slate-600 mt-1">
          Tải lên tập lệnh Windows Batch (<code className="font-mono">.bat</code>,{' '}
          <code className="font-mono">.cmd</code>) để kiểm tra tĩnh, chấm điểm bằng Học máy
          và tổng hợp kết luận bằng AI Agent ReAct. Tệp tuyệt đối không bị thực thi.
        </p>
      </div>

      {/* Khu vực kéo thả tải tệp */}
      <div
        onDragOver={(e) => e.preventDefault()}
        onDrop={onDrop}
        className="bg-white rounded-xl border-2 border-dashed border-slate-300 hover:border-blue-500 transition-colors p-8 text-center shadow-sm"
      >
        <div className="mx-auto w-12 h-12 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center">
          <UploadCloud className="w-6 h-6" />
        </div>
        <h2 className="mt-3 text-base font-semibold text-slate-900">
          Kéo thả tệp .bat hoặc .cmd vào đây
        </h2>
        <p className="mt-1 text-xs text-slate-500">
          Dung lượng tối đa: 2 MB • Định dạng hỗ trợ: .bat, .cmd • Chỉ đọc phân tích tĩnh trong bộ nhớ
        </p>
        <label className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700 cursor-pointer transition-colors shadow-sm">
          <span>Chọn tệp Batch Script</span>
          <input
            type="file"
            accept=".bat,.cmd"
            onChange={onInputChange}
            className="hidden"
          />
        </label>
      </div>

      {/* Thẻ thông tin tệp đã chọn */}
      {selectedFile && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="p-2.5 rounded-lg bg-blue-50 text-blue-600">
                <FileCode2 className="w-5 h-5" />
              </div>
              <div className="min-w-0">
                <div className="text-sm font-semibold text-slate-900 break-all">
                  {selectedFile.name}
                </div>
                <div className="mt-1 text-xs text-slate-500 space-y-0.5">
                  <div>
                    Kích thước:{' '}
                    <span className="font-mono font-medium text-slate-700">
                      {selectedFile.size.toLocaleString()} byte
                    </span>
                  </div>
                  <div className="break-all">
                    SHA-256: <span className="font-mono text-slate-700">{clientHash}</span>
                  </div>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void handleAnalyze()}
              disabled={analyzing}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 text-white text-sm font-semibold hover:bg-blue-700 disabled:opacity-60 transition-colors shadow-sm"
            >
              {analyzing ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Đang phân tích...
                </>
              ) : (
                <>
                  <ShieldCheck className="w-4 h-4" />
                  Bắt đầu phân tích Tĩnh + ML + AI Agent
                </>
              )}
            </button>
          </div>

          {/* Tiến trình xử lý */}
          {activeStep >= 0 && (
            <div className="pt-4 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {PIPELINE_STEPS.map((label, idx) => {
                const done = activeStep > idx;
                const current = activeStep === idx && analyzing;
                return (
                  <div
                    key={label}
                    className={`rounded-lg border p-3 text-xs flex items-center gap-2.5 ${
                      done
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                        : current
                          ? 'bg-blue-50 border-blue-200 text-blue-800'
                          : 'bg-slate-50 border-slate-200 text-slate-500'
                    }`}
                  >
                    {done ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                    ) : current ? (
                      <Loader2 className="w-4 h-4 text-blue-600 animate-spin shrink-0" />
                    ) : (
                      <div className="w-4 h-4 rounded-full border border-slate-300 shrink-0" />
                    )}
                    <span className="font-medium">{label}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="rounded-xl bg-red-50 border border-red-200 p-4 text-sm text-red-800 flex items-start gap-3">
          <AlertCircle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold">Lỗi kiểm tra / phân tích tệp</div>
            <p className="mt-0.5">{error}</p>
          </div>
        </div>
      )}

      {/* Tóm tắt kết quả nhanh */}
      {result && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-3 flex-wrap">
              <span className="text-sm font-semibold text-slate-900">
                Hoàn tất phân tích: {result.filename}
              </span>
              <ClassificationBadge label={result.classification} />
              <span className="text-sm font-bold text-slate-900">
                Điểm rủi ro: {result.risk_score}/100
              </span>
            </div>
            <p className="text-xs text-slate-600 max-w-3xl">
              {result.agent_trace?.explanation ?? result.static_analysis?.summary}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => navigate(`/results/${result.id}`)}
              className="px-4 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700"
            >
              Mở báo cáo chi tiết
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
