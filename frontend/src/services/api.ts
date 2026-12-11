const API_BASE = '/api';

export function getStoredToken(): string | null {
  return localStorage.getItem('dw_token') || sessionStorage.getItem('dw_token');
}

export function setStoredToken(token: string | null, rememberMe = true) {
  if (!token) {
    localStorage.removeItem('dw_token');
    sessionStorage.removeItem('dw_token');
    return;
  }
  if (rememberMe) {
    localStorage.setItem('dw_token', token);
    sessionStorage.removeItem('dw_token');
  } else {
    sessionStorage.setItem('dw_token', token);
    localStorage.removeItem('dw_token');
  }
}

export async function apiRequest<T = any>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (res.status === 401 && path !== '/auth/login' && path !== '/auth/register') {
    setStoredToken(null);
  }

  const contentType = res.headers.get('content-type') || '';
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    if (contentType.includes('application/json')) {
      const err = await res.json().catch(() => ({}));
      if (typeof err.detail === 'string') message = err.detail;
      else if (Array.isArray(err.detail) && err.detail[0]?.msg) {
        message = String(err.detail[0].msg).replace(/^Value error,\s*/i, '');
      }
    }
    throw new Error(message);
  }

  if (contentType.includes('application/json')) {
    return res.json();
  }
  return (await res.text()) as unknown as T;
}

export async function downloadWithAuth(path: string, filename: string) {
  const token = getStoredToken();
  const res = await fetch(`${API_BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) throw new Error('Failed to download report');
  const blob = await res.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}
