import { createContext, useContext, useState } from 'react';
import type { RequestView } from '../api/types';

type Inspection = { original: string | null; setOriginal: (value: string | null) => void; current: RequestView | null; setCurrent: (value: RequestView | null) => void; clear: () => void };
const Context = createContext<Inspection | null>(null);
export function InspectionProvider({children}:{children:React.ReactNode}) {
  const [original,setOriginal] = useState<string|null>(null); const [current,setCurrent] = useState<RequestView|null>(null);
  return <Context.Provider value={{original,setOriginal,current,setCurrent,clear:()=>{setOriginal(null);setCurrent(null);}}}>{children}</Context.Provider>;
}
export function useInspection(){const value=useContext(Context);if(!value) throw new Error('Inspection context missing');return value;}
