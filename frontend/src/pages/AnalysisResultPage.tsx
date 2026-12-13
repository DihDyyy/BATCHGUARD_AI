import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  Bot,
  Cpu,
  Download,
  FileCode2,
  Link2,
  ShieldAlert,
} from 'lucide-react';
import {
  ClassificationBadge,
  SeverityBadge,
  translateCategory,
} from '../components/ClassificationBadge';
import { getAnalysisDetail, getAnalysisHistory, getExportUrl } from '../services/api';
import type { AnalysisDetail } from '../types/system';

export function AnalysisResultPage() {
  const { id } = useParams<{ id?: string }>();
  const [record, setRecord] = useState<AnalysisDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        let targetId = id;
        if (!targetId) {
          const hist = await getAnalysisHistory({ limit: 1 });
          targetId = hist.items[0]?.id;
        }
        if (!targetId) {
          setRecord(null);
          return;
        }
        const detail = await getAnalysisDetail(targetId);
        setRecord(detail);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Không thể tải báo cáo phân tích.');
      } finally {
        setLoading(false);
      }
    };
    void load();
  }, [id]);

  if (loading) {
    return <div className="p-8 text-sm text-slate-500">Đang tải kết quả phân tích...</div>;
  }

  if (error) {
    return (
      <div className="rounded-xl bg-red-50 border border-red-200 p-6 text-sm text-red-700">
        {error}
      </div>
    );
  }

  if (!record) {
    return (
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-8 text-center">
        <p className="text-sm text-slate-600">Chưa có tệp nào được phân tích.</p>
        <Link
          to="/analysis"
          className="mt-4 inline-flex items-center px-4 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700"
        >
          Phân tích tệp BAT đầu tiên
        </Link>
      </div>
    );
  }

  const staticRep = record.static_analysis;
  const mlPred = record.ml_prediction;
  const agent = record.agent_trace;
  const findings = staticRep?.findings ?? [];
  const flaggedLines = new Set(findings.map((f) => f.line_number));
  const rawLines = (record.raw_content || '').split(/\r?\n/);

  return (
    <div className="space-y-6">
      {/* Tiêu đề */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">
              {record.filename}
            </h1>
            <ClassificationBadge label={record.classification} />
          </div>
          <p className="mt-1 font-mono text-xs text-slate-500 break-all">
            SHA-256: {record.sha256} • {record.file_size.toLocaleString()} byte ({record.encoding})
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <Link
            to="/history"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white border border-slate-200 text-slate-700 text-xs font-semibold hover:bg-slate-50"
          >
            Quay lại lịch sử
          </Link>
          <a
            href={getExportUrl(record.id, 'markdown')}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white border border-slate-200 text-slate-700 text-xs font-semibold hover:bg-slate-50"
          >
            <Download className="w-4 h-4" />
            Xuất Markdown
          </a>
          <a
            href={getExportUrl(record.id, 'json')}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-blue-600 text-white text-xs font-semibold hover:bg-blue-700"
          >
            <Download className="w-4 h-4" />
            Xuất JSON
          </a>
        </div>
      </div>

      {/* Lưới tóm tắt: Điểm rủi ro, ML, AI Agent */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase text-slate-500">
            <span>Điểm rủi ro tổng hợp</span>
            <ShieldAlert className="w-4 h-4 text-blue-600" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-4xl font-bold text-slate-900">
              {record.risk_score ?? 0}
            </span>
            <span className="text-sm text-slate-500">/ 100</span>
          </div>
          <div className="mt-3 h-2.5 w-full rounded-full bg-slate-100 overflow-hidden">
            <div
              className={`h-full rounded-full ${
                (record.risk_score ?? 0) >= 65
                  ? 'bg-red-600'
                  : (record.risk_score ?? 0) >= 25
                    ? 'bg-amber-500'
                    : 'bg-emerald-600'
              }`}
              style={{ width: `${Math.min(100, Math.max(0, record.risk_score ?? 0))}%` }}
            />
          </div>
          <div className="mt-3 text-xs text-slate-600">
            Điểm tĩnh: <span className="font-semibold">{staticRep?.risk_score ?? 0}/100</span> •
            Điểm làm rối: <span className="font-semibold">{staticRep?.obfuscation.obfuscation_score ?? 0}/100</span>
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase text-slate-500">
            <span>Dự đoán mô hình Học máy (ML)</span>
            <Cpu className="w-4 h-4 text-blue-600" />
          </div>
          {mlPred?.available ? (
            <div className="mt-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-slate-900">
                  {mlPred.model_name}
                </span>
                <ClassificationBadge label={mlPred.predicted_label ?? 'Unknown'} />
              </div>
              <div className="text-xs text-slate-600">
                Xác suất độc hại:{' '}
                <span className="font-mono font-bold text-slate-900">
                  {((mlPred.malicious_probability ?? 0) * 100).toFixed(2)}%
                </span>
              </div>
              <div className="text-xs text-slate-500 font-mono">
                Mã mô hình: {mlPred.model_id} • Schema v{mlPred.feature_schema_version} • {mlPred.inference_time_ms} ms
              </div>
            </div>
          ) : (
            <div className="mt-3 text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg p-3">
              {mlPred?.detail ?? 'Chưa có mô hình ML nào được tải.'}
            </div>
          )}
        </div>

        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between text-xs font-semibold uppercase text-slate-500">
            <span>Giải thích của AI Agent ReAct</span>
            <Bot className="w-4 h-4 text-blue-600" />
          </div>
          <p className="mt-3 text-xs text-slate-700 leading-relaxed">
            {agent?.explanation ?? staticRep?.summary}
          </p>
          <div className="mt-3 text-[11px] font-mono text-slate-500">
            Chế độ:{' '}
            {agent?.execution_mode === 'llm_react'
              ? 'LLM ReAct'
              : 'ReAct tất định (8 công cụ)'}{' '}
            • Công cụ đã gọi: {agent?.tools_called.length ?? 0}
          </div>
        </div>
      </div>

      {/* Tương quan chuỗi hành vi */}
      {staticRep && staticRep.correlations.length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-900">
            <Link2 className="w-4 h-4 text-blue-600" />
            Tương quan chuỗi hành vi theo ngữ cảnh
          </div>
          <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-3">
            {staticRep.correlations.map((c) => (
              <div
                key={c.correlation_id}
                className="rounded-lg border border-amber-200 bg-amber-50/50 p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900">{c.title}</span>
                  <span className="font-mono text-xs font-semibold text-amber-800">
                    +{c.score_delta} điểm
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-700">{c.explanation}</p>
                <div className="mt-2 text-[11px] font-mono text-slate-500">
                  {c.correlation_id} • Dòng liên quan: {c.line_numbers.join(', ') || 'ngữ cảnh'}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Bảng phát hiện tĩnh và bằng chứng */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-blue-600" />
            <h2 className="text-base font-semibold text-slate-900">
              Câu lệnh đáng ngờ & Bằng chứng kiểm chứng ({findings.length})
            </h2>
          </div>
        </div>
        {findings.length === 0 ? (
          <div className="p-6 text-sm text-slate-500">
            Không phát hiện luật cảnh báo tĩnh nào khớp với tập lệnh này.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 text-xs uppercase text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-3">Dòng</th>
                  <th className="px-4 py-3">Mã luật</th>
                  <th className="px-4 py-3">Mức độ</th>
                  <th className="px-4 py-3">Nhóm hành vi</th>
                  <th className="px-4 py-3">Dấu hiệu phát hiện & Giải thích</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {findings.map((f, idx) => (
                  <tr key={`${f.rule_id}-${f.line_number}-${idx}`} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3 font-mono text-xs font-bold text-blue-700">
                      Dòng {f.line_number}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700">{f.rule_id}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3 text-xs font-medium text-slate-700">
                      {translateCategory(f.category)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-900 text-xs">{f.title}</div>
                      <div className="text-xs text-slate-600 mt-0.5">{f.explanation}</div>
                      <div className="mt-1 font-mono text-[11px] bg-slate-100 text-slate-800 px-2 py-1 rounded break-all">
                        {f.line_content}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Chỉ dấu IOC & Làm rối */}
      {staticRep && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
            <h3 className="text-sm font-semibold text-slate-900">
              Chỉ dấu mạng & hệ thống trích xuất (IOCs)
            </h3>
            <dl className="mt-3 space-y-2 text-xs">
              <div>
                <dt className="font-semibold text-slate-500">
                  Đường dẫn URL ({staticRep.strings.urls.length})
                </dt>
                <dd className="font-mono text-slate-800 break-all">
                  {staticRep.strings.urls.join(', ') || 'Không có'}
                </dd>
              </div>
              <div>
                <dt className="font-semibold text-slate-500">
                  Địa chỉ IPv4 ({staticRep.strings.ips.length})
                </dt>
                <dd className="font-mono text-slate-800">
                  {staticRep.strings.ips.join(', ') || 'Không có'}
                </dd>
              </div>
              <div>
                <dt className="font-semibold text-slate-500">
                  Khóa Registry ({staticRep.strings.registry_keys.length})
                </dt>
                <dd className="font-mono text-slate-800 break-all">
                  {staticRep.strings.registry_keys.join(', ') || 'Không có'}
                </dd>
              </div>
            </dl>
          </div>

          <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
            <h3 className="text-sm font-semibold text-slate-900">
              Kỹ thuật làm rối mã & Giải mã Base64
            </h3>
            <div className="mt-3 text-xs space-y-2">
              <div>
                Kỹ thuật phát hiện:{' '}
                <span className="font-mono text-slate-800">
                  {staticRep.obfuscation.techniques.join(', ') || 'Không phát hiện'}
                </span>
              </div>
              <div>
                Entropy Shannon:{' '}
                <span className="font-mono font-semibold text-slate-900">
                  {staticRep.strings.shannon_entropy}
                </span>{' '}
                • Tỉ lệ ký tự đặc biệt:{' '}
                <span className="font-mono font-semibold text-slate-900">
                  {(staticRep.obfuscation.symbol_ratio * 100).toFixed(1)}%
                </span>
              </div>
              {staticRep.strings.decoded_base64_previews.length > 0 && (
                <div>
                  <div className="font-semibold text-slate-500">
                    Nội dung Base64 giải mã tĩnh:
                  </div>
                  {staticRep.strings.decoded_base64_previews.map((p, i) => (
                    <pre
                      key={i}
                      className="mt-1 p-2 rounded bg-slate-900 text-emerald-300 font-mono text-[11px] overflow-x-auto"
                    >
                      {p}
                    </pre>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Nhật ký bước chạy của AI Agent (thu gọn) */}
      {agent && agent.timeline.length > 0 && (
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-6">
          <details>
            <summary className="text-sm font-semibold text-slate-900 cursor-pointer flex items-center gap-2">
              <Bot className="w-4 h-4 text-blue-600" />
              Nhật ký thực thi AI Agent ReAct ({agent.timeline.length} bước)
            </summary>
            <div className="mt-4 space-y-2.5">
              {agent.timeline.map((s) => (
                <div
                  key={s.step}
                  className="rounded-lg border border-slate-200 p-3 bg-slate-50/50 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-blue-700">Bước {s.step}</span>
                      <span className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 font-mono text-[11px]">
                        {s.phase}
                      </span>
                      {s.tool_name && (
                        <span className="font-mono text-slate-700">{s.tool_name}</span>
                      )}
                    </div>
                    <span className="font-mono text-slate-500">{s.duration_ms} ms</span>
                  </div>
                  <div className="mt-1 text-slate-700">{s.observation_summary}</div>
                </div>
              ))}
            </div>
          </details>
        </div>
      )}

      {/* Nội dung tệp gốc chỉ đọc */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-6 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <FileCode2 className="w-4 h-4 text-blue-600" />
            Nội dung tệp Batch gốc (Chỉ đọc)
          </div>
          <span className="text-xs text-slate-500">
            Các dòng tô đỏ chứa dấu hiệu cảnh báo tĩnh
          </span>
        </div>
        <div className="bg-slate-950 text-slate-100 font-mono text-xs overflow-x-auto max-h-96 overflow-y-auto p-3">
          {rawLines.map((line, i) => {
            const lineNo = i + 1;
            const flagged = flaggedLines.has(lineNo);
            return (
              <div
                key={lineNo}
                className={`flex gap-4 px-2 py-0.5 rounded ${
                  flagged ? 'bg-red-950/70 border-l-2 border-red-500' : ''
                }`}
              >
                <span className="w-8 shrink-0 text-right text-slate-500 select-none">
                  {lineNo}
                </span>
                <span className="whitespace-pre">{line || ' '}</span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
