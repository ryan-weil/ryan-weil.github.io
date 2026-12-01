export const SITE = {
  title: 'Ryan Weil',
  tagline: 'Security Researcher',
  description: 'Security research & software development',
  bio: 'I love to publish writeups and do research in my free time. Here you can expect writeups on malware analysis, deobfuscation and general security research, plus the tools I build along the way.',
  avatar: '/favicons/android-chrome-256x256.png',
};

export const NAV = [
  { label: 'Research', href: '/research/' },
  { label: 'Tools', href: '/tools/' },
];

export type SocialIcon = 'github' | 'linkedin' | 'rss';

export const SOCIALS: { label: string; href: string; icon: SocialIcon }[] = [
  { label: 'GitHub', href: 'https://github.com/ryan-weil', icon: 'github' },
  { label: 'LinkedIn', href: 'https://www.linkedin.com/in/ryan-weil/', icon: 'linkedin' },
  { label: 'RSS', href: '/feed.xml', icon: 'rss' },
];
