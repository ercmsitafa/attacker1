import React from 'react';

interface RedlineLogoMarkProps {
  className?: string;
}

export const RedlineLogoMark: React.FC<RedlineLogoMarkProps> = ({ className = 'w-10 h-10' }) => {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-label="Redline Academy Emblem"
    >
      <path
        d="M32 4L56 13V30C56 44.8 45.4 56.2 32 60C18.6 56.2 8 44.8 8 30V13L32 4Z"
        fill="#09090B"
        stroke="#09090B"
        strokeWidth="2"
      />
      <path
        d="M32 9L51 16.2V30C51 41.8 42.6 51.1 32 54.5C21.4 51.1 13 41.8 13 30V16.2L32 9Z"
        stroke="#27272A"
        strokeWidth="1.5"
      />
      <path
        d="M20 22H36C40.4 22 43.5 24.7 43.5 28.5C43.5 31.6 41.4 33.9 38.2 34.6L44 43H37.2L32.1 35.1H26V43H20V22ZM26 26.8V30.8H35.2C36.8 30.8 37.8 29.9 37.8 28.8C37.8 27.6 36.8 26.8 35.2 26.8H26Z"
        fill="#FFFFFF"
      />
      <rect x="20" y="45.5" width="24" height="3.2" rx="1" fill="#DC2626" />
    </svg>
  );
};
