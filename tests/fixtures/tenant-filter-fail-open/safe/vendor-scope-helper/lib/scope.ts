export type Filter = Record<string, unknown>;

export function scopeToVendor(filter: Filter, vendorId?: string | null): Filter {
  if (!vendorId) {
    throw new Error('vendor scope required');
  }
  return { ...filter, vendorId };
}
