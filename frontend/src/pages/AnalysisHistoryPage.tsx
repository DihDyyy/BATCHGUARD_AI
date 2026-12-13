import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye, RefreshCw, Search, Trash2 } from 'lucide-react';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { deleteAnalysis, getAnalysisHistory, getExportUrl } from '../services/api';
import type { AnalysisSummary } from '../types/system';

const FILTERS = [
  { value: 'All', label: 'Tất cả' },
  { value: 'Benign', label: 'An toàn' },
  { value: 'Suspicious', label: 'Đáng ngờ' },
  { value: 'Malicious', label: 'Độc hại' },
  { value: 'Unknown', label: 'Chưa xác định' },
];

export function AnalysisHistoryPage() {
  const [items, setItems] = useState<AnalysisSummary[]>([]);
  const [classification, setClassification] = useState('All');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await getAnalysisHistory({ classification, search, limit: 100 });
      setItems(res.items);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [classification]);

  const handleDelete = async (id: string) => {
    await deleteAnalysis(id);
    await load();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Lịch sử phân tích</h1>
          <p className="text-sm text-slate-600 mt-1">
            Danh sách toàn bộ các tập lệnh Windows Batch đã phân tích và lưu trong SQLite.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-white border border-slate-200 text-slate-700 text-sm font-medium hover:bg-slate-50 shadow-sm self-start sm:self-auto"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Làm mới
        </button>
      </div>

      {/* Bộ lọc & Tìm kiếm */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm p-4 flex flex-col md:flex-row md:items-center gap-3 justify-between">
        <div className="flex flex-wrap gap-1.5">
          {FILTERS.map((f) => (
            <button
              key={f.value}
              type="button"
              onClick={() => setClassification(f.value)}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                classification === f.value
                  ? 'bg-blue-600 text-white'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void load();
          }}
          className="flex items-center gap-2"
        >
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Tìm theo tên tệp hoặc SHA-256..."
              className="pl-9 pr-3 py-2 rounded-lg border border-slate-200 text-sm w-64 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button
            type="submit"
            className="px-3.5 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700"
          >
            Tìm kiếm
          </button>
        </form>
      </div>

      {/* Bảng kết quả */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        {items.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-500">
            {loading
              ? 'Đang tải danh sách bản ghi...'
              : 'Không có bản ghi phân tích nào phù hợp với bộ lọc.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 text-xs uppercase text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-5 py-3">Tên tệp</th>
                  <th className="px-5 py-3">Kích thước</th>
                  <th className="px-5 py-3">Mã băm SHA-256</th>
                  <th className="px-5 py-3">Phân loại</th>
                  <th className="px-5 py-3">Rủi ro</th>
                  <th className="px-5 py-3">Thời gian</th>
                  <th className="px-5 py-3 text-right">Thao tác</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {items.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3.5 font-medium text-slate-900">{row.filename}</td>
                    <td className="px-5 py-3.5 text-xs text-slate-600">
                      {row.file_size.toLocaleString()} B
                    </td>
                    <td className="px-5 py-3.5 font-mono text-xs text-slate-500">
                      {row.sha256.slice(0, 14)}...
                    </td>
                    <td className="px-5 py-3.5">
                      <ClassificationBadge label={row.classification} />
                    </td>
                    <td className="px-5 py-3.5 font-semibold text-slate-800">
                      {row.risk_score ?? 0}/100
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-500">
                      {row.created_at ? new Date(row.created_at).toLocaleString('vi-VN') : '-'}
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center justify-end gap-2">
                        <Link
                          to={`/results/${row.id}`}
                          className="p-1.5 rounded-md text-blue-600 hover:bg-blue-50"
                          title="Xem báo cáo chi tiết"
                        >
                          <Eye className="w-4 h-4" />
                        </Link>
                        <a
                          href={getExportUrl(row.id, 'markdown')}
                          target="_blank"
                          rel="noreferrer"
                          className="p-1.5 rounded-md text-slate-600 hover:bg-slate-100"
                          title="Xuất báo cáo Markdown"
                        >
                          <Download className="w-4 h-4" />
                        </a>
                        <button
                          type="button"
                          onClick={() => void handleDelete(row.id)}
                          className="p-1.5 rounded-md text-red-600 hover:bg-red-50"
                          title="Xóa bản ghi"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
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
