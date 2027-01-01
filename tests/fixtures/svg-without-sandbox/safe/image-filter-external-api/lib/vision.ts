import OpenAI from 'openai';

const client = new OpenAI();

export async function describeAttachments(files: File[]): Promise<string> {
  const images = files.filter((file) => file.type.startsWith('image/'));
  const content = await Promise.all(
    images.map(async (file) => ({
      type: 'image_url' as const,
      image_url: { url: `data:${file.type};base64,${Buffer.from(await file.arrayBuffer()).toString('base64')}` },
    })),
  );
  const completion = await client.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: [{ type: 'text', text: 'Describe these images.' }, ...content] }],
  });
  return completion.choices[0]?.message?.content ?? '';
}
