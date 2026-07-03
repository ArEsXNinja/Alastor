import { create } from 'zustand';

export interface JobSummary {
    job_id: string;
    filename: string;
    status: string;
    score: number;
}

interface JobStoreState {
    recentJobs: JobSummary[];
    setRecentJobs: (jobs: JobSummary[]) => void;
    currentJobId: string | null;
    setCurrentJobId: (id: string | null) => void;
}

export const useJobStore = create<JobStoreState>((set) => ({
    recentJobs: [],
    setRecentJobs: (jobs) => set({ recentJobs: jobs }),
    currentJobId: null,
    setCurrentJobId: (id) => set({ currentJobId: id }),
}));
