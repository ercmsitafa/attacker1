import React, { useState } from 'react';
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

export const Header: React.FC<HeaderProps> = ({
  activeView,
  onNavigate,
  userEmail,
  userHandle,
  userName,
  authBusy,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const isCatalogOrCourse =
    activeView === 'catalog' || activeView === 'course';
  const isProfileActive = activeView === 'profile';

  const accountLabel = userEmail
    ? `@${userHandle || userName?.split(' ')[0] || 'profile'}`
    : authBusy
    ? 'Signing In...'
    : 'Account · Profile';

  return (
    <header className="sticky top-0 z-40 bg-white/95 backdrop-blur-sm border-b border-zinc-200">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4 lg:gap-8">
        {/* Zone 1: Brand Crest + Wordmark */}
        <a
          href="/"
          onClick={(e) => {
            e.preventDefault();
            onNavigate('welcome');
            setMobileMenuOpen(false);
          }}
          className="inline-flex items-center gap-2.5 font-display text-lg font-bold tracking-tight text-[#09090B] whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#DC2626]"
        >
          <RedlineLogoMark className="w-7 h-7 shrink-0" />
          <span>Redline Academy</span>
        </a>

        {/* Zone 2: 5 clean single-line navigation links */}
        <nav aria-label="Primary Navigation" className="hidden md:flex items-center gap-7">
          {NAV_ITEMS.map((item) => {
            const isActive =
              item.id === 'catalog' ? isCatalogOrCourse : activeView === item.id;
            return (
              <a
                key={item.id}
                href={buildPathForView(item.id)}
                onClick={(e) => {
                  e.preventDefault();
                  onNavigate(item.id);
                }}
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

        {/* Zone 3: 1 primary action opening Account, Profile, Winning Progress & Settings */}
        <div className="flex items-center gap-3 shrink-0">
          <a
            href="/profile"
            onClick={(e) => {
              e.preventDefault();
              onNavigate('profile');
              setMobileMenuOpen(false);
            }}
            className={`hidden sm:inline-flex items-center px-4 py-2 text-xs font-semibold rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 ${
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
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="md:hidden inline-flex items-center justify-center w-10 h-10 rounded-lg border border-zinc-200 text-zinc-900 hover:bg-zinc-100 transition-colors"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="md:hidden border-t border-zinc-200 bg-white px-4 py-4 space-y-2">
          {NAV_ITEMS.map((item) => {
            const isActive =
              item.id === 'catalog' ? isCatalogOrCourse : activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onNavigate(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full text-left px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-zinc-950 text-white'
                    : 'text-zinc-700 hover:bg-zinc-100'
                }`}
              >
                {item.label}
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => {
              onNavigate('paths');
              setMobileMenuOpen(false);
            }}
            className={`w-full text-left px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
              activeView === 'paths'
                ? 'bg-zinc-950 text-white'
                : 'text-zinc-700 hover:bg-zinc-100'
            }`}
          >
            Skill Paths
          </button>
          <div className="pt-2 border-t border-zinc-100">
            <button
              type="button"
              onClick={() => {
                onNavigate('profile');
                setMobileMenuOpen(false);
              }}
              className="w-full px-3 py-2.5 rounded-lg text-sm font-semibold text-white bg-[#DC2626] hover:bg-[#B91C1C]"
            >
              {accountLabel} · Winning Progress &amp; Settings
            </button>
          </div>
        </div>
      )}
    </header>
  );
};
