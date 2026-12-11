import React, { useEffect, useState } from 'react';
import {
  Award,
  BookOpen,
  Compass,
  Crosshair,
  Home,
  Menu,
  Shield,
  Terminal,
  Trophy,
  User,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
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

const NAV_ITEMS: { id: ActiveView; label: string; icon: LucideIcon }[] = [
  { id: 'catalog', label: 'Catalog', icon: BookOpen },
  { id: 'attack-defense', label: 'Attack & Defense', icon: Crosshair },
  { id: 'range', label: 'Remote Range', icon: Terminal },
  { id: 'labs', label: 'Security Labs', icon: Shield },
  { id: 'assessments', label: 'Assessments', icon: Award },
];

const MOBILE_DRAWER_ITEMS: { id: ActiveView; label: string; icon: LucideIcon }[] = [
  { id: 'welcome', label: 'Home Overview', icon: Home },
  ...NAV_ITEMS,
  { id: 'competitions', label: 'Competitions', icon: Trophy },
  { id: 'paths', label: 'Skill Paths', icon: Compass },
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
      <div className="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-2 sm:gap-4 lg:gap-8">
        {/* Zone 1: Brand Crest + Wordmark */}
        <a
          href="/"
          onClick={(e) => handleNavClick(e, 'welcome')}
          className="inline-flex items-center gap-1.5 sm:gap-2.5 font-display text-sm sm:text-lg font-bold tracking-tight text-[#09090B] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#DC2626]"
        >
          <RedlineLogoMark className="w-6 h-6 sm:w-7 sm:h-7 shrink-0" />
          <span>Redline Academy</span>
        </a>

        {/* Zone 2: 5 clean single-line navigation links on desktop (lg+) */}
        <nav
          aria-label="Primary Navigation"
          className="hidden lg:flex items-center lg:gap-5 xl:gap-7"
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
                className={`relative py-1 text-sm font-medium whitespace-nowrap shrink-0 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#DC2626] ${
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

        {/* Zone 3: Mobile/Tablet Icon Action Cluster + Desktop Account CTA */}
        <div className="flex items-center gap-1 sm:gap-2 shrink-0">
          {/* Tablet & Mobile Icon Shortcuts (< lg) */}
          <a
            href={buildPathForView('catalog')}
            aria-label="Courses Catalog"
            title="Catalog"
            aria-current={isCatalogOrCourse ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'catalog')}
            className={`lg:hidden inline-flex items-center justify-center w-9 h-9 sm:w-10 sm:h-10 rounded-lg border transition-colors ${
              isCatalogOrCourse
                ? 'bg-[#09090B] border-[#09090B] text-white'
                : 'border-zinc-200 text-zinc-700 hover:bg-zinc-100 hover:text-[#09090B]'
            }`}
          >
            <BookOpen className="w-4 h-4" />
          </a>

          <a
            href={buildPathForView('attack-defense')}
            aria-label="Attack & Defense Studio"
            title="Attack & Defense"
            aria-current={activeView === 'attack-defense' ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'attack-defense')}
            className={`lg:hidden inline-flex items-center justify-center w-9 h-9 sm:w-10 sm:h-10 rounded-lg border transition-colors ${
              activeView === 'attack-defense'
                ? 'bg-[#DC2626] border-[#DC2626] text-white'
                : 'border-zinc-200 text-zinc-700 hover:bg-zinc-100 hover:text-[#09090B]'
            }`}
          >
            <Crosshair className="w-4 h-4" />
          </a>

          <a
            href={buildPathForView('range')}
            aria-label="Remote Practice Range"
            title="Remote Range"
            aria-current={activeView === 'range' ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'range')}
            className={`lg:hidden inline-flex items-center justify-center w-9 h-9 sm:w-10 sm:h-10 rounded-lg border transition-colors ${
              activeView === 'range'
                ? 'bg-[#DC2626] border-[#DC2626] text-white'
                : 'border-zinc-200 text-zinc-700 hover:bg-zinc-100 hover:text-[#09090B]'
            }`}
          >
            <Terminal className="w-4 h-4" />
          </a>

          <a
            href={buildPathForView('labs')}
            aria-label="Interactive Security Labs"
            title="Security Labs"
            aria-current={activeView === 'labs' ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'labs')}
            className={`hidden md:inline-flex lg:hidden items-center justify-center w-10 h-10 rounded-lg border transition-colors ${
              activeView === 'labs'
                ? 'bg-[#09090B] border-[#09090B] text-white'
                : 'border-zinc-200 text-zinc-700 hover:bg-zinc-100 hover:text-[#09090B]'
            }`}
          >
            <Shield className="w-4 h-4" />
          </a>

          {/* Compact Mobile Icon-only Account/Profile Button (< sm) */}
          <a
            href="/profile"
            aria-label="Profile & Account"
            title={accountLabel}
            aria-current={isProfileActive ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'profile')}
            className={`sm:hidden inline-flex items-center justify-center w-9 h-9 rounded-lg border transition-colors ${
              isProfileActive
                ? 'bg-[#DC2626] border-[#DC2626] text-white'
                : userEmail
                ? 'bg-zinc-100 border-zinc-200 text-[#09090B]'
                : 'bg-[#09090B] border-[#09090B] text-white'
            }`}
          >
            <User className="w-4 h-4" />
          </a>

          {/* Tablet & Desktop Account/Profile Button (sm+) */}
          <a
            href="/profile"
            aria-current={isProfileActive ? 'page' : undefined}
            onClick={(e) => handleNavClick(e, 'profile')}
            className={`hidden sm:inline-flex items-center gap-1.5 min-h-[40px] max-w-[170px] truncate px-3.5 lg:px-4 py-2 text-xs font-semibold rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#DC2626] ${
              isProfileActive
                ? 'bg-[#DC2626] text-white'
                : userEmail
                ? 'text-[#09090B] bg-zinc-100 border border-zinc-200 hover:border-[#09090B]'
                : 'text-white bg-[#09090B] hover:bg-[#DC2626]'
            }`}
          >
            <User className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{accountLabel}</span>
          </a>

          <button
            type="button"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-nav-drawer"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="lg:hidden inline-flex items-center justify-center w-9 h-9 sm:w-11 sm:h-11 rounded-lg border border-zinc-200 text-zinc-900 hover:bg-zinc-100 transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#DC2626]"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Responsive Tablet & Mobile Navigation Drawer + Backdrop (< lg) */}
      {mobileMenuOpen && (
        <>
          <div
            aria-hidden="true"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden fixed inset-x-0 top-16 bottom-0 z-30 bg-black/25 backdrop-blur-[1px]"
          />
          <nav
            id="mobile-nav-drawer"
            aria-label="Mobile and Tablet Navigation"
            className="lg:hidden relative z-40 border-t border-zinc-200 bg-white px-4 py-3.5 space-y-1.5 max-h-[calc(100dvh-4rem)] overflow-y-auto shadow-lg"
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
              {MOBILE_DRAWER_ITEMS.map((item) => {
                const Icon = item.icon;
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
                    <span className="inline-flex items-center gap-2.5">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          isActive ? 'text-[#DC2626]' : 'text-zinc-500'
                        }`}
                      />
                      <span>{item.label}</span>
                    </span>
                    {isActive && (
                      <span className="text-[11px] font-mono text-[#DC2626]">ACTIVE</span>
                    )}
                  </a>
                );
              })}
            </div>
            <div className="pt-2.5 mt-2 border-t border-zinc-200">
              <a
                href="/profile"
                aria-current={isProfileActive ? 'page' : undefined}
                onClick={(e) => handleNavClick(e, 'profile')}
                className={`flex items-center justify-center gap-2 w-full min-h-[44px] px-3.5 py-2.5 rounded-lg text-sm font-semibold transition-colors ${
                  isProfileActive
                    ? 'bg-[#09090B] text-white'
                    : 'text-white bg-[#DC2626] hover:bg-[#B91C1C]'
                }`}
              >
                <User className="w-4 h-4 shrink-0" />
                <span>{accountLabel} · Certs, LMS &amp; Settings</span>
              </a>
            </div>
          </nav>
        </>
      )}
    </header>
  );
};
