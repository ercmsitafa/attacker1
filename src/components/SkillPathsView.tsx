import React from 'react';
import { ArrowRight, CheckCircle2 } from 'lucide-react';
import { Course, LearningProgressState, SkillPath } from '../types/curriculum';
import {
  computeCourseCompletion,
  computeSkillPathProgress,
} from '../utils/courseProgress';

interface SkillPathsViewProps {
  paths: SkillPath[];
  courses: Course[];
  progress: LearningProgressState;
  onSelectCourse: (courseId: string) => void;
}

export const SkillPathsView: React.FC<SkillPathsViewProps> = ({
  paths,
  courses,
  progress,
  onSelectCourse,
}) => {
  return (
    <div className="py-8 space-y-8">
      <div className="border-b border-zinc-200 pb-6">
        <p className="text-xs font-mono font-semibold text-[#DC2626] mb-2">
          ROLE-ALIGNED TRAINING TRACKS
        </p>
        <h1 className="font-display text-3xl font-bold text-[#09090B] tracking-tight">
          Cybersecurity Skill Paths
        </h1>
        <p className="text-sm text-zinc-600 mt-1 max-w-2xl">
          Follow structured multi-course sequences tailored to offensive red teaming, SOC detection engineering, and zero-trust cloud architecture.
        </p>
      </div>

      <div className="space-y-6">
        {paths.map((path, index) => {
          const pathSummary = computeSkillPathProgress(path, courses, progress);
          const pathCourses = path.courseIds
            .map((id) => courses.find((c) => c.id === id))
            .filter((c): c is Course => Boolean(c));

          return (
            <section
              key={path.id}
              className="bg-white border border-zinc-200 rounded-xl p-6 sm:p-8 space-y-6"
            >
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-5 border-b border-zinc-200">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-zinc-500">
                    <span className="font-semibold text-[#DC2626]">
                      0{index + 1}. {path.role}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">{path.estimatedHours} hrs total</span>
                    <span aria-hidden="true">·</span>
                    <span>{path.focusAreas.join(' / ')}</span>
                  </div>
                  <h2 className="font-display text-2xl font-bold text-[#09090B]">
                    {path.title}
                  </h2>
                  <p className="text-sm text-zinc-600 max-w-3xl">{path.description}</p>
                </div>

                <div className="shrink-0 flex items-center gap-4">
                  <div className="text-left lg:text-right">
                    <p className="text-xs text-zinc-500">Path Completion</p>
                    <p className="font-display text-2xl font-bold text-[#09090B] tabular-nums">
                      {pathSummary.averagePercent}%
                    </p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {pathCourses.map((course, stepIdx) => {
                  const cSum = computeCourseCompletion(course, progress);
                  return (
                    <div
                      key={course.id}
                      className="p-4 rounded-lg bg-[#FAFAFA] border border-zinc-200 flex flex-col justify-between gap-4"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="text-[#DC2626] font-semibold">
                            Step 0{stepIdx + 1} · {course.code}
                          </span>
                          {cSum.percentComplete === 100 && (
                            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                          )}
                        </div>
                        <h3 className="font-display text-base font-bold text-[#09090B]">
                          {course.title}
                        </h3>
                        <p className="text-xs text-zinc-600 tabular-nums">
                          {cSum.completedLessonsCount}/{cSum.totalLessonsCount} lessons ·{' '}
                          {cSum.percentComplete}% complete
                        </p>
                      </div>

                      <button
                        type="button"
                        onClick={() => onSelectCourse(course.id)}
                        className="inline-flex items-center justify-between w-full px-3 py-2 text-xs font-semibold text-[#09090B] bg-white border border-zinc-200 rounded-lg hover:border-[#09090B] transition-colors"
                      >
                        <span>
                          {cSum.percentComplete > 0 ? 'Continue Course' : 'Begin Course'}
                        </span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  );
                })}
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
};
