import { ActiveView } from '../types/curriculum';

export interface ParsedAppRoute {
  view: ActiveView;
  courseId?: string;
}

const VALID_STATIC_VIEWS: Record<string, ActiveView> = {
  '/': 'welcome',
  '/catalog': 'catalog',
  '/attack-defense': 'attack-defense',
  '/range': 'range',
  '/labs': 'labs',
  '/paths': 'paths',
  '/competitions': 'competitions',
  '/assessments': 'assessments',
  '/profile': 'profile',
  '/lms': 'profile',
};

export function parseLocationToRoute(pathname: string, search: string): ParsedAppRoute {
  try {
    const sp = new URLSearchParams(search || '');
    if (sp.get('pair') && sp.get('token')) {
      return { view: 'pair' };
    }
    if (sp.get('verify')) {
      return { view: 'assessments' };
    }
    if (sp.get('autostart') === '1') {
      return { view: 'catalog' };
    }
  } catch {
    // Fallback to pathname parsing
  }

  const cleanPath = (pathname || '/').replace(/\/+$/, '') || '/';
  if (cleanPath.startsWith('/course/')) {
    const cid = decodeURIComponent(cleanPath.slice('/course/'.length)).trim();
    if (cid) return { view: 'course', courseId: cid };
  }
  if (cleanPath.startsWith('/assessments/')) {
    const cid = decodeURIComponent(cleanPath.slice('/assessments/'.length)).trim();
    return cid ? { view: 'assessments', courseId: cid } : { view: 'assessments' };
  }

  const mapped = VALID_STATIC_VIEWS[cleanPath];
  if (mapped) {
    return { view: mapped };
  }
  return { view: 'welcome' };
}

export function buildPathForView(view: ActiveView, courseId?: string): string {
  switch (view) {
    case 'welcome':
      return '/';
    case 'catalog':
      return '/catalog';
    case 'course':
      return courseId ? `/course/${encodeURIComponent(courseId)}` : '/catalog';
    case 'attack-defense':
      return '/attack-defense';
    case 'range':
      return '/range';
    case 'labs':
      return '/labs';
    case 'paths':
      return '/paths';
    case 'competitions':
      return '/competitions';
    case 'assessments':
      return '/assessments';
    case 'profile':
      return '/profile';
    case 'pair':
      return '/range';
  }
}
