import type { Metadata } from 'next';
import localFont from 'next/font/local';
import './globals.css';
import './theme-dark.css';
import './theme-overrides.css';
import {THEME_BOOT} from '../components/theme-boot';
const interfaceFont = localFont({src:'./fonts/Manrope.ttf',display:'swap',variable:'--font-interface',weight:'200 800'});
export const metadata: Metadata = {title:'DroidLens · Android malware analysis',description:'Static, runtime and AI analysis of Android APK files'};
export default function Layout({children}:{children:React.ReactNode}) {
  return <html lang="en" suppressHydrationWarning><head><script dangerouslySetInnerHTML={{__html:THEME_BOOT}}/></head><body className={interfaceFont.variable}>{children}</body></html>;
}
