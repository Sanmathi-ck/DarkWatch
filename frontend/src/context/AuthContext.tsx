import React, { createContext, useContext, useEffect, useState } from 'react';
import { apiRequest, getStoredToken, setStoredToken } from '../services/api';
import { useTheme } from './ThemeContext';

export interface UserData {
  id: number;
  full_name: string;
  email: string;
  role: string;
  organization?: { id: number; name: string; tier: string } | null;
  preferences?: {
    theme: 'dark' | 'light';
    email_alerts: boolean;
    weekly_digest: boolean;
    default_monitoring_interval_hours: number;
  };
}

interface AuthContextValue {
  user: UserData | null;
  loading: boolean;
  login: (email: string, password: string, rememberMe?: boolean) => Promise<void>;
  register: (data: {
    full_name: string;
    email: string;
    password: string;
    confirm_password: string;
    accepted_terms: boolean;
  }) => Promise<string[]>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  loading: true,
  login: async () => {},
  register: async () => [],
  logout: async () => {},
  refreshUser: async () => {},
});

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserData | null>(null);
  const [loading, setLoading] = useState(true);
  const { setTheme } = useTheme();

  const refreshUser = async () => {
    const token = getStoredToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const res = await apiRequest<{ user: UserData }>('/auth/me');
      setUser(res.user);
      if (res.user.preferences?.theme) {
        setTheme(res.user.preferences.theme);
      }
    } catch {
      setStoredToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshUser();
  }, []);

  const login = async (email: string, password: string, remember_me = false) => {
    const res = await apiRequest<{ access_token: string; user: UserData }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password, remember_me }),
    });
    setStoredToken(res.access_token, remember_me);
    if (remember_me) {
      localStorage.setItem('dw_remember_email', email);
    } else {
      localStorage.removeItem('dw_remember_email');
    }
    setUser(res.user);
    if (res.user.preferences?.theme) {
      setTheme(res.user.preferences.theme);
    }
  };

  const register = async (data: {
    full_name: string;
    email: string;
    password: string;
    confirm_password: string;
    accepted_terms: boolean;
  }): Promise<string[]> => {
    const res = await apiRequest<{ access_token: string; user: UserData; recovery_keys: string[] }>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(data),
    });
    setStoredToken(res.access_token, true);
    setUser(res.user);
    return res.recovery_keys || [];
  };

  const logout = async () => {
    try {
      await apiRequest('/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    setStoredToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
