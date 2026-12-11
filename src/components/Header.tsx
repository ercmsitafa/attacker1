import React, { useEffect, useState } from 'react';
import { Menu, X } from 'lucide-react';
import { ActiveView } from '../types/curriculum';
import { buildPathForView } from '../utils/routing';
import { RedlineLogoMark } from './RedlineLogoMark';

interface HeaderProps {
  activeView: ActiveView;
  onNavigate: (view: ActiveView) => void;
  userEmail: string | null;
  userHandle: string | null;
  userName: string | null;
  authBusy: boolean;
}

const NAV_ITEMS: { id: ActiveView; label: string }[] = [
  { id: 'catalog', label: 'Catalog' },
  { id: 'range', label: 'Remote Range' },
  { id: 'labs', label: 'Interactive Labs' },
  { id: 'competitions', label: 'Competitions' },
  { id: 'assessments', label: 'Assessments' },
];

const MOBILE_DRAWER_ITEMS: { id: ActiveView; label: string }[] = [
  { id: 'welcome', label: 'Home Overview' },
  ...NAV_ITEMS,
  { id: 'paths', label: 'Skill Paths' },
];

export const Header: React.FC<HeaderProps> = ({
  activeView,
  onNavigate,
  userEmail,
  userHandle,
  userName,
  authBusy,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const isCatalogOrCourse =
    activeView === 'catalog' || activeView === 'course';
  const isProfileActive = activeView === 'profile';

  const accountLabel = userEmail
    ? `@${userHandle || userName?.split(' ')[0] || 'profile'}`
    : authBusy
    ? 'Signing In...'
    : 'Account · Profile';

  const handleNavClick = (
    e: React.MouseEvent<HTMLAnchorElement>,
    target: ActiveView
  ) => {
    e.preventDefault();
    onNavigate(target);
    setMobileMenuOpen(false);
  };

  return (
    <header className="sticky top-0 z-40 bg-white/95 backdrop-blur-sm border-b border-zinc-200">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-3 md:gap-6 lg:gap-8">
        {/* Zone 1: Brand Crest + Wordmark */}
        <a
          href="/"
          onClick={(e) => handleNavClick(e, 'welcome')}
          className="inline-flex items-center gap-2.5 font-display text-base sm:text-lg font-bold tracking-tight text-[#09090B] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#DC2626]"
        >
          <RedlineLogoMark className="w-7 h-7 shrink-0" />
          <span>Redline Academy</span>
        </a>

        {/* Zone 2: 5 clean single-line navigation links */}
        <nav
          aria-label="Primary Navigation"
          className="hidden md:flex items-center md:gap-4 lg:gap-6 xl:gap-7"
        >
          {NAV_ITEMS.map((item) => {
            const isActive =
              item.id === 'catalog' ? isCatalogOrCourse : activeView === item.id;
            return (
              <a
                key={item.id}
                href={buildPathForView(item.id)}
                aria-current={isActive ? 'page' : undefined}
                onClick={(e) => handleNavClick(e, item.id)}
                className={`relative py-1 md:text-[13px] lg:text-sm font-medium whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#DC2626] ${
                  isActive
                    ? 'text-[#09090B]'
                    : 'text-zinc-600 hover:text-[#09090B]'
                }`}
              >
                {item.label}
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 -bottom-1 h-0.5 bg-[#DC2626]"
                  />
                )}
              </a>
            );
          })}
        </nav>

        {/* Zone 3: 1 primary action + compact mobile menu trigger */}
        <div className="flex items-center gap-2.5 shrink-0">
          <a
            href="/profile"
            aria-current={isProfileActive ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'profile')}
            className={`hidden sm:inline-flex items-center min-h-[40px] max-w-[165px] truncate px-3.5 lg:px-4 py-2 text-xs font-semibold rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#DC2626] ${
              isProfileActive
                ? 'bg-[#DC2626] text-white'
                : userEmail
                ? 'text-[#09090B] bg-zinc-100 border border-zinc-200 hover:border-[#09090B]'
                : 'text-white bg-[#09090B] hover:bg-[#DC2626]'
            }`}
          >
            {accountLabel}
          </a>

          <button
            type="button"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-nav-drawer"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="md:hidden inline-flex items-center justify-center w-11 h-11 rounded-lg border border-zinc-200 text-zinc-900 hover:bg-zinc-100 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#DC2626]"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Responsive Mobile Navigation Drawer + Backdrop */}
      {mobileMenuOpen && (
        <>
          <div
            aria-hidden="true"
            onClick={() => setMobileMenuOpen(false)}
            className="md:hidden fixed inset-x-0 top-16 bottom-0 z-30 bg-black/25 backdrop-blur-[1px]"
          />
          <nav
            id="mobile-nav-drawer"
            aria-label="Mobile Navigation"
            className="md:hidden relative z-40 border-t border-zinc-200 bg-white px-4 py-3.5 space-y-1.5 max-h-[calc(100dvh-4rem)] overflow-y-auto shadow-lg"
          >
            {MOBILE_DRAWER_ITEMS.map((item) => {
              const isActive =
                item.id === 'catalog' ? isCatalogOrCourse : activeView === item.id;
              return (
                <a
                  key={item.id}
                  href={buildPathForView(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  onClick={(e) => handleNavClick(e, item.id)}
                  className={`flex items-center justify-between w-full min-h-[44px] px-3.5 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-[#09090B] text-white'
                      : 'text-zinc-700 hover:bg-zinc-100'
                  }`}
                >
                  <span>{item.label}</span>
                  {isActive && (
                    <span className="text-[11px] font-mono text-[#DC2626]">ACTIVE</span>
                  )}
                </a>
              );
            })}
            <div className="pt-2.5 mt-2 border-t border-zinc-200">
              <a
                href="/profile"
                aria-current={isProfileActive ? 'page' : undefined}
                onClick={(e) => handleNavClick(e, 'profile')}
                className={`flex items-center justify-center w-full min-h-[44px] px-3.5 py-2.5 rounded-lg text-sm font-semibold transition-colors ${
                  isProfileActive
                    ? 'bg-[#09090B] text-white'
                    : 'text-white bg-[#DC2626] hover:bg-[#B91C1C]'
                }`}
              >
                {accountLabel} · Certs, LMS &amp; Settings
              </a>
            </div>
          </nav>
        </>
      )}
    </header>
  );
};
