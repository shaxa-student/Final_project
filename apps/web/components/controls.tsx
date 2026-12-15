'use client';
import {tr} from './i18n';
import {useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import {api, type Session} from './api';

export const reportSections = ['indicators', 'rules', 'intelligence', 'dynamic', 'ai', 'notes'];
export function ReportOptions({value,onChange}:{value:string[];onChange:(value:string[])=>void}) {
  return <fieldset className="report-options"><legend>{tr("Report sections (identity and coverage are always included)")}</legend>
    {reportSections.map(section=><label className="checkbox" key={section}><input type="checkbox" checked={value.includes(section)} onChange={e=>onChange(e.target.checked?[...value,section]:value.filter(s=>s!==section))}/>{tr(section)}</label>)}
  </fieldset>;
}

export function ProfilePanel() {
  const me=useQuery({queryKey:['me'],queryFn:()=>api<Session>('/auth/me')});
  const [error,setError]=useState('');
  return <section className="panel padded"><h2>{tr("Your profile")}</h2><p className="muted">{tr("Updating your email or password signs out all your sessions. Workspace memberships are retained.")}</p>
    <form className="form-row" onSubmit={async e=>{e.preventDefault();setError('');const f=new FormData(e.currentTarget);try {
      await api('/auth/profile','PATCH',{email:f.get('email'),current_password:f.get('current'),password:f.get('password')});location.reload();
    } catch(e){setError((e as Error).message);}}}>
      <label>{tr("Profile email")}<input key={me.data?.email} name="email" type="email" defaultValue={me.data?.email} required autoComplete="username"/></label>
      <label>{tr("Current password")}<input name="current" type="password" required autoComplete="current-password"/></label>
      <label>{tr("New password")}<input name="password" type="password" minLength={8} maxLength={256} required autoComplete="new-password"/></label>
      <button>{tr("Update profile and sign out")}</button>
    </form>{error&&<p role="alert" className="error">{tr(error)}</p>}
  </section>;
}

