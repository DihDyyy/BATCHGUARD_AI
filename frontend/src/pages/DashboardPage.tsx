import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Cpu,
  Database,
  FileSearch,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { getAnalysisHistory, getSystemStatus } from '../services/api';
import type { AnalysisSummary, ComponentState, SystemStatusResponse } from '../types/system';

function statusBadge(state: ComponentState) {
  switch (state) {
    case 'ready':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200';
    case 'not_loaded':
    case 'unconfigured':
      return 'bg-amber-50 text-amber-700 border-amber-200';
    case 'error':
      return 'bg-red-50 text-red-700 border-red-200';
  }
}

function statusText(state?: ComponentState, loading?: boolean): string {
  if (!state) return loading ? 'Đang kiểm tra' : 'Ngoại tuyến';
  switch (state) {
    case 'ready':
      return 'Sẵn sàng';
    case 'not_loaded':
      return 'Chưa tải';
    case 'unconfigured':
      return 'Chưa cấu hình LLM';
    case 'error':
      return 'Lỗi';
  }
}

function localizeDetail(component: string, detail?: string): string {
  if (!detail) return 'Đang chờ phản hồi từ máy chủ Backend...';
  if (component === 'backend' && detail.includes('running')) {
    return 'Dịch vụ FastAPI đang hoạt động bình thường.';
  }
  if (component === 'database' && detail.includes('connected')) {
    return 'Đã kết nối cơ sở dữ liệu SQLite cục bộ.';
  }
  if (component === 'ml') {
    const match = detail.match(/Active model '([^']+)' registered \((\d+) total\)/);
    if (match) {
      return `Mô hình đang hoạt động: '${match[1]}' (tổng ${match[2]} mô hình đã xác thực).`;
    }
    if (detail.includes('No active model')) {
      return 'Chưa có mô hình ML nào được kích hoạt. Hãy huấn luyện và đồng bộ từ VMware.';
    }
  }
  if (component === 'agent') {
    if (detail.includes('not configured')) {
      return 'Chưa cấu hình API Key LLM (đang chạy chế độ ReAct tất định bằng 8 công cụ nội bộ).';
    }
    if (detail.includes('Configured provider')) {
      return detail.replace('Configured provider', 'Đã cấu hình nhà cung cấp LLM');
    }
  }
  return detail;
}

export function DashboardPage() {
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [recent, setRecent] = useState<AnalysisSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, hist] = await Promise.all([
        getSystemStatus(),
        getAnalysisHistory({ limit: 6 }),
      ]);
      setStatus(st);
      setRecent(hist.items);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Không thể kết nối tới máy chủ Backend của BatchGuard AI.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const counts = status?.analysis_counts ?? {
    total: 0,
    Benign: 0,
    Suspicious: 0,
    Malicious: 0,
    Unknown: 0,
  };

  const chartData = [
    { name: 'An toàn', count: counts.Benign, color: '#059669' },
    { name: 'Đáng ngờ', count: counts.Suspicious, color: '#d97706' },
    { name: 'Độc hại', count: counts.Malicious, color: '#dc2626' },
    { name: 'Chưa xác định', count: counts.Unknown, color: '#64748b' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Bảng điều khiển tổng quan an ninh
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Trạng thái trực tiếp từ máy chủ Backend, cơ sở dữ liệu SQLite, kho mô hình ML
            và AI Agent LangGraph ReAct.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            to="/analysis"
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-white border border-slate-200 text-slate-700 text-sm font-medium hover:bg-slate-50 transition-colors shadow-sm"
          >
            <FileSearch className="w-4 h-4 text-blue-600" />
            Phân tích tệp BAT
          </Link>
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700 disabled:opacity-60 transition-colors shadow-sm"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Làm mới
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl bg-red-50 border border-red-200 p-4 text-sm text-red-800 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold">Không thể kết nối tới Backend</div>
            <p className="mt-0.5 text-red-700">{error}</p>
          </div>
        </div>
      )}

      {/* Thẻ chỉ số tổng quan */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Tổng tệp đã phân tích</span>
            <FileSearch className="w-5 h-5 text-blue-600" />
          </div>
          <div className="mt-3 text-3xl font-bold text-slate-900">{counts.total}</div>
          <div className="mt-1 text-xs text-slate-500">Lưu trữ trong SQLite cục bộ</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">An toàn</span>
            <CheckCircle2 className="w-5 h-5 text-emerald-600" />
          </div>
          <div className="mt-3 text-3xl font-bold text-emerald-700">{counts.Benign}</div>
          <div className="mt-1 text-xs text-slate-500">Tập lệnh Windows Batch sạch</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Đáng ngờ</span>
            <AlertTriangle className="w-5 h-5 text-amber-500" />
          </div>
          <div className="mt-3 text-3xl font-bold text-amber-600">{counts.Suspicious}</div>
          <div className="mt-1 text-xs text-slate-500">Cần chuyên viên xem xét thêm</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-5">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Độc hại</span>
            <ShieldAlert className="w-5 h-5 text-red-600" />
          </div>
          <div className="mt-3 text-3xl font-bold text-red-600">{counts.Malicious}</div>
          <div className="mt-1 text-xs text-slate-500">Phát hiện dấu hiệu mã độc rõ rệt</div>
        </div>
      </div>

      {/* Biểu đồ + Trạng thái thành phần */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-white rounded-xl border border-slate-200 shadow-sm p-6">
          <h2 className="text-base font-semibold text-slate-900">
            Biểu đồ phân bố kết quả phân tích
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Số liệu thực tế từ các tệp đã phân tích trong cơ sở dữ liệu.
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="name" tick={{ fontSize: 12, fill: '#475569' }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: '#475569' }} />
                <Tooltip formatter={(value) => [value, 'Số lượng']} />
                <Bar dataKey="count" name="Số lượng" radius={[6, 6, 0, 0]}>
                  {chartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-6 bg-white rounded-xl border border-slate-200 shadow-sm p-6">
          <h2 className="text-base font-semibold text-slate-900">
            Trạng thái thành phần hệ thống
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Giám sát trạng thái hoạt động thực tế của Backend, SQLite, Mô hình ML và AI Agent.
          </p>
          <div className="mt-4 space-y-3">
            {[
              { key: 'backend', title: 'Backend API (FastAPI)', icon: Server, data: status?.backend },
              { key: 'database', title: 'Cơ sở dữ liệu (SQLite)', icon: Database, data: status?.database },
              { key: 'ml', title: 'Kho mô hình Học máy (ML)', icon: Cpu, data: status?.ml_model },
              { key: 'agent', title: 'AI Agent ReAct (LangGraph)', icon: Bot, data: status?.ai_agent },
            ].map(({ key, title, icon: Icon, data }) => (
              <div
                key={key}
                className="rounded-lg border border-slate-200 p-3.5 flex items-start gap-3 bg-slate-50/50"
              >
                <div className="p-2 rounded-lg bg-white border border-slate-200 text-blue-600">
                  <Icon className="w-4 h-4" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-900">{title}</span>
                    <span
                      className={`px-2 py-0.5 rounded-full text-xs font-medium border ${
                        data
                          ? statusBadge(data.status)
                          : 'bg-slate-100 text-slate-600 border-slate-200'
                      }`}
                    >
                      {statusText(data?.status, loading)}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-600 break-words">
                    {localizeDetail(key, data?.detail)}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Lịch sử phân tích gần đây */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Phân tích gần đây</h2>
            <p className="text-xs text-slate-500">Các tập lệnh Windows Batch mới nhất đã được quét.</p>
          </div>
          <Link
            to="/history"
            className="inline-flex items-center gap-1 text-xs font-semibold text-blue-600 hover:text-blue-700"
          >
            Xem tất cả <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {recent.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            Chưa có tệp nào được phân tích. Hãy tải lên một tệp{' '}
            <code className="font-mono">.bat</code> hoặc <code className="font-mono">.cmd</code>{' '}
            tại mục{' '}
            <Link to="/analysis" className="text-blue-600 font-medium underline">
              Phân tích tệp
            </Link>
            .
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 text-xs uppercase text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-6 py-3">Tên tệp</th>
                  <th className="px-6 py-3">Mã băm SHA-256</th>
                  <th className="px-6 py-3">Phân loại</th>
                  <th className="px-6 py-3">Điểm rủi ro</th>
                  <th className="px-6 py-3 text-right">Thao tác</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {recent.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/70">
                    <td className="px-6 py-3.5 font-medium text-slate-900">{item.filename}</td>
                    <td className="px-6 py-3.5 font-mono text-xs text-slate-500">
                      {item.sha256.slice(0, 16)}...
                    </td>
                    <td className="px-6 py-3.5">
                      <ClassificationBadge label={item.classification} />
                    </td>
                    <td className="px-6 py-3.5 font-semibold text-slate-800">
                      {item.risk_score ?? 0}/100
                    </td>
                    <td className="px-6 py-3.5 text-right">
                      <Link
                        to={`/results/${item.id}`}
                        className="text-blue-600 hover:text-blue-700 text-xs font-semibold"
                      >
                        Xem báo cáo
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
