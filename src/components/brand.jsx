import React from 'react';
import { cn } from '../lib/utils.js';

export function Brand({ compact = false, light = false }) {
  return <a className={cn('brand-lockup', compact && 'brand-compact', light && 'brand-light')} href="/" aria-label="CloudShield home">
    <img className="brand-symbol" src="/cloudshield-mark.svg" alt="" width="42" height="42"/>
    {!compact && <span className="brand-wordmark"><b>cloudshield</b><small>SECURITY OPERATIONS</small></span>}
  </a>;
}
export default Brand;
